import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import current_user, get_db
from app.core.clientip import client_ip
from app.audit.service import AuditError, record_event
from app.auth import ratelimit
from app.db.models import AppUser
from app.devices import service

router = APIRouter(prefix="/devices", tags=["devices"])


class EnrollRequest(BaseModel):
    code: str = Field(min_length=16, max_length=64)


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
