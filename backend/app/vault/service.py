"""Secret lifecycle. Values are encrypted before touching the database and are only
decrypted by `decrypt_current` (called by the reveal flow after all checks)."""
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import Secret, SecretVersion
from app.vault import crypto
from app.vault.keys import KeyProvider
from app.vms import service as vm_service


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _live(owner_id: uuid.UUID):
    return (Secret.owner_user_id == owner_id, Secret.deleted_at.is_(None))


def get_secret(db: Session, owner_id: uuid.UUID, secret_id: uuid.UUID,
               lock: bool = False) -> Secret | None:
    q = select(Secret).where(Secret.id == secret_id, *_live(owner_id))
    return db.execute(q.with_for_update() if lock else q).scalar_one_or_none()


def list_secrets(db: Session, owner_id: uuid.UUID, environment: str | None, type_: str | None,
                 vm_id: uuid.UUID | None, limit: int, offset: int) -> list[Secret]:
    q = select(Secret).where(*_live(owner_id)).order_by(Secret.name).limit(limit).offset(offset)
    if environment:
        q = q.where(Secret.environment == environment)
    if type_:
        q = q.where(Secret.type == type_)
    if vm_id:
        q = q.where(Secret.vm_id == vm_id)
    return list(db.execute(q).scalars())


def _check_vm(db: Session, owner_id: uuid.UUID, vm_id: uuid.UUID | None) -> bool:
    return vm_id is None or vm_service.get_vm(db, owner_id, vm_id) is not None


def create_secret(db: Session, provider: KeyProvider, owner_id: uuid.UUID, meta: dict,
                  value: bytes, now: datetime | None = None) -> Secret | None:
    """Returns None if the linked VM is not visible to the owner."""
    now = now or _now()
    if not _check_vm(db, owner_id, meta.get("vm_id")):
        return None
    secret = Secret(owner_user_id=owner_id, created_at=now, updated_at=now, current_version=1,
                    id=uuid.uuid4(), **meta)
    db.add(secret)
    db.flush()
    _add_version(db, provider, secret, 1, value, owner_id, now)
    return secret


def _add_version(db, provider, secret, version, value, user_id, now) -> SecretVersion:
    sealed = crypto.seal(provider, secret.id, version, value)
    sv = SecretVersion(secret_id=secret.id, version=version, ciphertext=sealed.ciphertext,
                       nonce=sealed.nonce, wrapped_dek=sealed.wrapped_dek, key_id=sealed.key_id,
                       algorithm=sealed.algorithm, created_at=now, created_by=user_id)
    db.add(sv)
    db.flush()
    return sv


def update_metadata(db: Session, owner_id: uuid.UUID, secret_id: uuid.UUID, changes: dict,
                    now: datetime | None = None) -> Secret | None | bool:
    """Returns the secret, None if not found, False if the VM link is invalid."""
    secret = get_secret(db, owner_id, secret_id, lock=True)
    if secret is None:
        return None
    if "vm_id" in changes and not _check_vm(db, owner_id, changes["vm_id"]):
        return False
    for k, v in changes.items():
        setattr(secret, k, v)
    secret.updated_at = now or _now()
    db.flush()
    return secret


def rotate(db: Session, provider: KeyProvider, owner_id: uuid.UUID, secret_id: uuid.UUID,
           value: bytes, now: datetime | None = None) -> Secret | None:
    """New version; the previous version stays (history) but is no longer current."""
    now = now or _now()
    secret = get_secret(db, owner_id, secret_id, lock=True)
    if secret is None:
        return None
    version = secret.current_version + 1
    _add_version(db, provider, secret, version, value, owner_id, now)
    secret.current_version = version
    secret.status = "active"
    secret.revoked_at = None
    secret.updated_at = now
    db.flush()
    return secret


def revoke(db: Session, owner_id: uuid.UUID, secret_id: uuid.UUID,
           now: datetime | None = None) -> Secret | None:
    now = now or _now()
    secret = get_secret(db, owner_id, secret_id, lock=True)
    if secret is None:
        return None
    secret.status, secret.revoked_at, secret.updated_at = "revoked", now, now
    for v in db.execute(select(SecretVersion).where(SecretVersion.secret_id == secret.id,
                                                    SecretVersion.revoked_at.is_(None))).scalars():
        v.revoked_at = now
    db.flush()
    return secret


def soft_delete(db: Session, owner_id: uuid.UUID, secret_id: uuid.UUID,
                now: datetime | None = None) -> Secret | None:
    now = now or _now()
    secret = get_secret(db, owner_id, secret_id, lock=True)
    if secret is None:
        return None
    secret.deleted_at = secret.updated_at = now
    secret.status = "revoked"
    db.flush()
    return secret


def versions(db: Session, owner_id: uuid.UUID, secret_id: uuid.UUID) -> list[SecretVersion] | None:
    if get_secret(db, owner_id, secret_id) is None:
        return None
    return list(db.execute(select(SecretVersion).where(SecretVersion.secret_id == secret_id)
                           .order_by(SecretVersion.version)).scalars())


def decrypt_current(db: Session, provider: KeyProvider, secret: Secret) -> tuple[bytes, int]:
    """ONLY for the reveal flow, after authorization and audit. Returns (value, version)."""
    row = db.execute(select(SecretVersion).where(
        SecretVersion.secret_id == secret.id,
        SecretVersion.version == secret.current_version)).scalar_one()
    if row.revoked_at is not None:
        raise crypto.DecryptionError("revoked")
    return crypto.unseal(provider, secret.id, row.version, row), row.version


def rotation_due_at(db: Session, secret: Secret) -> datetime | None:
    if not secret.rotation_interval_days:
        return None
    created = db.execute(select(func.max(SecretVersion.created_at)).where(
        SecretVersion.secret_id == secret.id)).scalar_one()
    return created + timedelta(days=secret.rotation_interval_days) if created else None


def has_live_secrets(db: Session, owner_id: uuid.UUID, vm_id: uuid.UUID) -> bool:
    return db.execute(select(func.count()).select_from(Secret).where(
        *_live(owner_id), Secret.vm_id == vm_id)).scalar_one() > 0


def rewrap_all(db: Session, provider: KeyProvider) -> int:
    """KEK rotation: re-wrap every DEK under the provider's active key. Returns rows changed."""
    n = 0
    for row in db.execute(select(SecretVersion).order_by(SecretVersion.secret_id,
                                                         SecretVersion.version)).scalars():
        wrapped, key_id = crypto.rewrap(provider, row.secret_id, row.version, row)
        row.wrapped_dek, row.key_id = wrapped, key_id
        n += 1
    db.flush()
    return n
