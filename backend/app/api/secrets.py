import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import current_session, current_user, get_db
from app.api.vms import _NAME, Env
from app.audit.service import AuditError, record_event
from app.db.models import AppUser, AuditEvent, Secret
from app.vault import crypto, service
from app.vault.keys import KeyProvider, KeyUnavailable, get_key_provider

router = APIRouter(prefix="/secrets", tags=["secrets"])

SecretType = Literal["password", "database", "api_key", "access_token", "ssh", "private_key",
                     "certificate", "service_account", "custom"]
STEP_UP_WINDOW = timedelta(minutes=5)
REVEAL_SECONDS = 30
REVEAL_PER_MINUTE = 10


def provider() -> KeyProvider:
    try:
        return get_key_provider()
    except KeyUnavailable:
        raise HTTPException(503, "Service unavailable")


class _Meta(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    @field_validator("name", check_fields=False)
    @classmethod
    def _name(cls, v):
        if v is not None and not _NAME.match(v):
            raise ValueError("invalid name")
        return v

    @field_validator("expires_at", check_fields=False)
    @classmethod
    def _tz(cls, v):
        if v is not None and v.tzinfo is None:
            raise ValueError("expires_at must include a timezone")
        return v


class SecretCreate(_Meta):
    name: str = Field(min_length=1, max_length=100)
    type: SecretType
    environment: Env
    vm_id: uuid.UUID | None = None
    expires_at: datetime | None = None
    rotation_interval_days: int | None = Field(default=None, ge=1, le=3650)
    value: SecretStr = Field(min_length=1, max_length=crypto.MAX_VALUE_BYTES)


class SecretUpdate(_Meta):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    environment: Env | None = None
    vm_id: uuid.UUID | None = None
    expires_at: datetime | None = None
    rotation_interval_days: int | None = Field(default=None, ge=1, le=3650)


class ValueBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: SecretStr = Field(min_length=1, max_length=crypto.MAX_VALUE_BYTES)


def _out(db: Session, s: Secret) -> dict:
    now = datetime.now(timezone.utc)
    return {"id": str(s.id), "name": s.name, "type": s.type,
            "vm_id": str(s.vm_id) if s.vm_id else None, "environment": s.environment,
            "status": s.status, "expires_at": s.expires_at,
            "expired": bool(s.expires_at and s.expires_at <= now),
            "rotation_interval_days": s.rotation_interval_days,
            "rotation_due_at": service.rotation_due_at(db, s),
            "current_version": s.current_version, "created_at": s.created_at,
            "updated_at": s.updated_at, "revoked_at": s.revoked_at}


def _audit(db, request, user, action, secret_id, result="success") -> None:
    record_event(db, action=action, result=result, user_id=user.id,
                 device_id=request.state.device_id, resource_type="secret",
                 resource_id=str(secret_id),
                 source_ip=request.client.host if request.client else None)


def _found(x):
    if x is None:
        raise HTTPException(404, "Not found")
    return x


def _finish(db: Session):
    """Commit; map DB conflicts (duplicate names) to a generic 409."""
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Conflict")


def _guard(db: Session, fn):
    """Run a change + its audit event atomically; fail closed on any problem."""
    try:
        return fn()
    except HTTPException:
        db.rollback()
        raise
    except KeyUnavailable:
        db.rollback()
        raise HTTPException(503, "Service unavailable")
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Conflict")
    except AuditError:
        db.rollback()
        raise HTTPException(500, "Internal error")


@router.post("", status_code=201)
def create(body: SecretCreate, request: Request, user: AppUser = Depends(current_user),
           db: Session = Depends(get_db), prov: KeyProvider = Depends(provider)):
    meta = body.model_dump(exclude={"value"})

    def go():
        s = service.create_secret(db, prov, user.id, meta, body.value.get_secret_value().encode())
        if s is None:
            raise HTTPException(404, "VM not found")
        _audit(db, request, user, "secret_create", s.id)
        return s
    s = _guard(db, go)
    _finish(db)
    return _out(db, s)


@router.get("")
def list_(environment: Env | None = None, type: SecretType | None = None,
          vm_id: uuid.UUID | None = None, limit: int = Query(50, ge=1, le=200),
          offset: int = Query(0, ge=0, le=100000), user: AppUser = Depends(current_user),
          db: Session = Depends(get_db)):
    return [_out(db, s) for s in service.list_secrets(db, user.id, environment, type, vm_id,
                                                      limit, offset)]


@router.get("/{secret_id}")
def read(secret_id: uuid.UUID, user: AppUser = Depends(current_user), db: Session = Depends(get_db)):
    return _out(db, _found(service.get_secret(db, user.id, secret_id)))


@router.patch("/{secret_id}")
def update(secret_id: uuid.UUID, body: SecretUpdate, request: Request,
           user: AppUser = Depends(current_user), db: Session = Depends(get_db)):
    changes = body.model_dump(exclude_unset=True)
    if "name" in changes and changes["name"] is None or "environment" in changes and \
            changes["environment"] is None:
        raise HTTPException(422, "invalid")

    def go():
        res = service.update_metadata(db, user.id, secret_id, changes)
        if res is False:
            raise HTTPException(404, "VM not found")
        s = _found(res)
        _audit(db, request, user, "secret_update", s.id)
        return s
    s = _guard(db, go)
    _finish(db)
    return _out(db, s)


@router.post("/{secret_id}/rotate")
def rotate(secret_id: uuid.UUID, body: ValueBody, request: Request,
           user: AppUser = Depends(current_user), db: Session = Depends(get_db),
           prov: KeyProvider = Depends(provider)):
    def go():
        s = _found(service.rotate(db, prov, user.id, secret_id,
                                  body.value.get_secret_value().encode()))
        _audit(db, request, user, "secret_rotate", s.id)
        return s
    s = _guard(db, go)
    _finish(db)
    return _out(db, s)


@router.post("/{secret_id}/revoke")
def revoke(secret_id: uuid.UUID, request: Request, user: AppUser = Depends(current_user),
           db: Session = Depends(get_db)):
    def go():
        s = _found(service.revoke(db, user.id, secret_id))
        _audit(db, request, user, "secret_revoke", s.id)
        return s
    s = _guard(db, go)
    _finish(db)
    return _out(db, s)


@router.delete("/{secret_id}")
def delete(secret_id: uuid.UUID, request: Request, user: AppUser = Depends(current_user),
           db: Session = Depends(get_db)):
    def go():
        s = _found(service.soft_delete(db, user.id, secret_id))
        _audit(db, request, user, "secret_delete", s.id)
    _guard(db, go)
    _finish(db)
    return {"status": "deleted"}


@router.get("/{secret_id}/versions")
def list_versions(secret_id: uuid.UUID, user: AppUser = Depends(current_user),
                  db: Session = Depends(get_db)):
    rows = _found(service.versions(db, user.id, secret_id))
    return [{"version": v.version, "created_at": v.created_at, "created_by": str(v.created_by),
             "revoked_at": v.revoked_at} for v in rows]  # never ciphertext or keys


@router.post("/{secret_id}/reveal")
def reveal(secret_id: uuid.UUID, request: Request, ctx=Depends(current_session),
           db: Session = Depends(get_db), prov: KeyProvider = Depends(provider)):
    """Reveal flow. Session, device and ownership are already enforced by the gate and
    dependencies; here: step-up -> rate limit -> audit(attempt) -> decrypt -> audit(result)."""
    session, user = ctx
    now = datetime.now(timezone.utc)
    ip = request.client.host if request.client else None

    def deny(status: int, detail: str):
        try:
            _audit(db, request, user, "secret_reveal", secret_id, "denied")
            db.commit()
        except Exception:
            db.rollback()
        raise HTTPException(status, detail)

    if session.step_up_at is None or now - session.step_up_at > STEP_UP_WINDOW:
        deny(403, "step_up_required")
    recent = db.execute(select(func.count()).select_from(AuditEvent).where(
        AuditEvent.user_id == user.id, AuditEvent.action == "secret_reveal",
        AuditEvent.result == "attempt", AuditEvent.ts > now - timedelta(minutes=1))).scalar_one()
    if recent >= REVEAL_PER_MINUTE:
        deny(429, "Too many requests")
    secret = service.get_secret(db, user.id, secret_id)
    if secret is None:
        raise HTTPException(404, "Not found")
    if secret.status != "active":
        deny(409, "Secret is revoked")

    try:  # the attempt is on record BEFORE any decryption happens
        _audit(db, request, user, "secret_reveal", secret.id, "attempt")
        db.commit()
    except AuditError:
        db.rollback()
        raise HTTPException(500, "Internal error")

    try:
        value, version = service.decrypt_current(db, prov, secret)
    except (KeyUnavailable, crypto.DecryptionError):
        try:
            _audit(db, request, user, "secret_reveal", secret.id, "failure")
            db.commit()
        except Exception:
            db.rollback()
        raise HTTPException(503, "Secret unavailable")
    try:
        _audit(db, request, user, "secret_reveal", secret.id, "success")
        db.commit()
    except AuditError:
        db.rollback()
        raise HTTPException(500, "Internal error")  # fail closed: no value without an audit trail
    return JSONResponse({"value": value.decode("utf-8", errors="replace"), "version": version,
                         "reveal_seconds": REVEAL_SECONDS})
