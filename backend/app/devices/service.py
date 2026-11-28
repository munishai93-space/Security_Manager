"""Device trust logic. Identity = SHA-256 fingerprint of the client certificate,
verified against our private CA by the reverse proxy; the app checks the registry."""
import hashlib
import hmac
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db.models import Device, DeviceEnrollment, UserSession

ENROLLMENT_TTL = timedelta(minutes=15)
MAX_PENDING_DEVICES = 10
LAST_SEEN_INTERVAL = timedelta(minutes=1)
_FP_RE = re.compile(r"^[0-9a-f]{64}$")


def normalize_fingerprint(raw: str | None) -> str | None:
    if not raw:
        return None
    fp = raw.strip().lower().replace(":", "")
    return fp if _FP_RE.match(fp) else None


def proxy_secret_ok(provided: str | None, expected: str) -> bool:
    """Constant-time check. Fails closed when no secret is configured."""
    if not expected or not provided:
        return False
    return hmac.compare_digest(provided.encode(), expected.encode())


def _hash_code(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def get_by_fingerprint(db: Session, fp: str) -> Device | None:
    return db.execute(select(Device).where(Device.cert_fingerprint == fp)).scalar_one_or_none()


def authenticate_device(db: Session, fp: str, now: datetime | None = None) -> Device | None:
    """Return the device only if it is trusted."""
    now = now or datetime.now(timezone.utc)
    dev = get_by_fingerprint(db, fp)
    if dev is None or dev.status != "trusted":
        return None
    if dev.last_seen_at is None or now - dev.last_seen_at > LAST_SEEN_INTERVAL:
        dev.last_seen_at = now
        db.flush()
    return dev


def count_pending(db: Session, owner_id: uuid.UUID) -> int:
    from sqlalchemy import func
    return db.execute(select(func.count()).select_from(Device).where(
        Device.owner_user_id == owner_id, Device.status == "pending")).scalar_one()


def create_pending_device(db: Session, owner_id: uuid.UUID, name: str,
                          now: datetime | None = None) -> tuple[Device, str]:
    """Returns the device and a one-time code (shown once, only its hash is stored)."""
    now = now or datetime.now(timezone.utc)
    dev = Device(name=name.strip()[:100], owner_user_id=owner_id, status="pending")
    db.add(dev)
    db.flush()
    code = secrets.token_urlsafe(16)
    db.add(DeviceEnrollment(device_id=dev.id, code_hash=_hash_code(code),
                            expires_at=now + ENROLLMENT_TTL))
    db.flush()
    return dev, code


def redeem_enrollment(db: Session, code: str, fp: str,
                      now: datetime | None = None) -> Device | None:
    now = now or datetime.now(timezone.utc)
    enr = db.execute(
        select(DeviceEnrollment).where(DeviceEnrollment.code_hash == _hash_code(code))
        .with_for_update()
    ).scalar_one_or_none()
    if enr is None or enr.used_at is not None or enr.expires_at <= now:
        return None
    dev = db.get(Device, enr.device_id)
    if dev is None or dev.status != "pending" or get_by_fingerprint(db, fp) is not None:
        return None
    enr.used_at = now
    dev.cert_fingerprint = fp
    dev.status = "trusted"
    dev.registered_at = now
    db.flush()
    return dev


def revoke_device(db: Session, owner_id: uuid.UUID, device_id: uuid.UUID, reason: str,
                  now: datetime | None = None) -> Device | None:
    """Owner-scoped (prevents IDOR). Also kills every session of that device."""
    now = now or datetime.now(timezone.utc)
    dev = db.execute(select(Device).where(Device.id == device_id,
                                          Device.owner_user_id == owner_id)).scalar_one_or_none()
    if dev is None:
        return None
    dev.status = "revoked"
    dev.revoked_at = now
    dev.revoked_reason = reason.strip()[:200]
    db.execute(update(UserSession).where(UserSession.device_id == dev.id,
                                         UserSession.revoked_at.is_(None)).values(revoked_at=now))
    db.flush()
    return dev


def list_devices(db: Session, owner_id: uuid.UUID) -> list[Device]:
    return list(db.execute(select(Device).where(Device.owner_user_id == owner_id)
                           .order_by(Device.created_at)).scalars())
