import re
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from app.api.deps import STEP_UP_WINDOW, current_session, current_user, get_db
from app.core.clientip import client_ip
from app.audit.service import AuditError, record_event
from app.auth import ratelimit
from app.db.models import AppUser
from app.devices import service

router = APIRouter(prefix="/devices", tags=["devices"])


class EnrollRequest(BaseModel):
    code: str = Field(min_length=16, max_length=64)


_DEVICE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,99}$")


class CreateDeviceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=100)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not _DEVICE_NAME.match(v):
            raise ValueError("invalid device name")
        return v


class RevokeRequest(BaseModel):
    reason: str = Field(default="revoked by owner", max_length=200)


def _ip(request: Request) -> str:
    return client_ip(request)


@router.post("/enroll")
def enroll(body: EnrollRequest, request: Request, db: Session = Depends(get_db)):
    """Reached with a valid CA-signed cert whose fingerprint is not yet registered."""
    fp: str = request.state.fingerprint
    now = datetime.now(timezone.utc)
    key = "enroll:" + fp
    try:
        wait = ratelimit.locked_seconds(db, [key], now)
        if wait:
            record_event(db, action="device_enroll", result="denied", source_ip=_ip(request))
            db.commit()
            raise HTTPException(429, "Too many attempts", headers={"Retry-After": str(wait)})
        dev = service.redeem_enrollment(db, body.code, fp, now)
        if dev is None:
            ratelimit.record_failure(db, key, now, ratelimit.ACCOUNT_THRESHOLD)
            record_event(db, action="device_enroll", result="failure", source_ip=_ip(request))
            db.commit()
            raise HTTPException(400, "Invalid enrollment code")
        record_event(db, action="device_enroll", result="success", user_id=dev.owner_user_id,
                     device_id=dev.id, resource_type="device", resource_id=str(dev.id),
                     source_ip=_ip(request))
        db.commit()
    except HTTPException:
        raise
    except AuditError:
        db.rollback()
        raise HTTPException(500, "Internal error")
    return {"status": "trusted", "device_id": str(dev.id)}


@router.post("", status_code=201)
def create_device(body: CreateDeviceRequest, request: Request, ctx=Depends(current_session),
                  db: Session = Depends(get_db)):
    """Add a device: creates a PENDING device and a one-time enrollment code (shown once, valid
    15 minutes). Needs a recent password re-check, so a hijacked session cannot add devices.
    The device still needs a certificate signed by the offline CA before the code does anything."""
    session, user = ctx
    now = datetime.now(timezone.utc)

    def deny(status: int, detail: str):
        try:
            record_event(db, action="device_create", result="denied", user_id=user.id,
                         device_id=request.state.device_id, source_ip=_ip(request))
            db.commit()
        except Exception:
            db.rollback()
        raise HTTPException(status, detail)

    if session.step_up_at is None or now - session.step_up_at > STEP_UP_WINDOW:
        deny(403, "step_up_required")
    if service.count_pending(db, user.id) >= service.MAX_PENDING_DEVICES:
        deny(409, "Too many pending devices; cancel some first")
    try:
        dev, code = service.create_pending_device(db, user.id, body.name, now)
        record_event(db, action="device_create", result="success", user_id=user.id,
                     device_id=request.state.device_id, resource_type="device",
                     resource_id=str(dev.id), source_ip=_ip(request))
        db.commit()
    except AuditError:
        db.rollback()
        raise HTTPException(500, "Internal error")
    return {"id": str(dev.id), "name": dev.name, "status": dev.status, "enrollment_code": code,
            "expires_in_seconds": int(service.ENROLLMENT_TTL.total_seconds())}


@router.get("")
def list_my_devices(user: AppUser = Depends(current_user), db: Session = Depends(get_db)):
    return [
        {"id": str(d.id), "name": d.name, "status": d.status,
         "registered_at": d.registered_at, "last_seen_at": d.last_seen_at,
         "revoked_at": d.revoked_at}
        for d in service.list_devices(db, user.id)
    ]


@router.post("/{device_id}/revoke")
def revoke(device_id: uuid.UUID, body: RevokeRequest, request: Request,
           user: AppUser = Depends(current_user), db: Session = Depends(get_db)):
    try:
        dev = service.revoke_device(db, user.id, device_id, body.reason)
        if dev is None:
            raise HTTPException(404, "Not found")  # same answer for missing and foreign IDs
        record_event(db, action="device_revoke", result="success", user_id=user.id,
                     device_id=request.state.device_id, resource_type="device",
                     resource_id=str(dev.id), source_ip=_ip(request))
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except AuditError:
        db.rollback()
        raise HTTPException(500, "Internal error")
    return {"status": "revoked"}
