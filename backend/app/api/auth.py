import re
from datetime import datetime, timezone

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import COOKIE_NAME, current_session, current_user, get_db
from app.core.clientip import client_ip
from app.audit.service import AuditError, record_event
from app.auth import ratelimit
from app.auth.passwords import needs_rehash, hash_password, verify_password
from app.auth.sessions import ABSOLUTE_TIMEOUT, create_session, revoke_session
from app.core.logging import redact
from app.db.models import AppUser, UserSession

router = APIRouter(prefix="/auth", tags=["auth"])
INVALID = HTTPException(status_code=401, detail="Invalid credentials")


_LOGIN_ID = re.compile(r"^[^\s\x00-\x1f\x7f]{3,320}$")


class LoginRequest(BaseModel):
    # "email" is the login ID: an email address or a domain ID such as CORP\name.
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)

    @field_validator("email")
    @classmethod
    def _login_id(cls, v: str) -> str:
        v = v.strip()
        if not _LOGIN_ID.match(v):
            raise ValueError("invalid login ID")
        return v


def _ctx(request: Request) -> tuple[str, str]:
    ip = client_ip(request)
    ua = request.headers.get("user-agent", "")[:256]
    if redact(ua) != ua:
        ua = "[omitted]"
    return ip, ua


@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    ip, ua = _ctx(request)
    email = body.email.strip().lower()
    akey, ikey = ratelimit.account_key(email), ratelimit.ip_key(ip)
    try:
        wait = ratelimit.locked_seconds(db, [akey, ikey], now)
        if wait:
            record_event(db, action="login", result="denied", source_ip=ip, user_agent=ua)
            db.commit()
            raise HTTPException(429, "Too many attempts", headers={"Retry-After": str(wait)})

        user = db.execute(select(AppUser).where(AppUser.email == email)).scalar_one_or_none()
        ok = verify_password(user.password_hash if user else None, body.password)
        if not (ok and user and user.status == "active"):
            ratelimit.record_failure(db, akey, now, ratelimit.ACCOUNT_THRESHOLD)
            ratelimit.record_failure(db, ikey, now, ratelimit.IP_THRESHOLD)
            record_event(db, action="login", result="failure", source_ip=ip, user_agent=ua,
                         user_id=user.id if user else None)
            db.commit()
            raise INVALID

        if needs_rehash(user.password_hash):
            user.password_hash = hash_password(body.password)
        ratelimit.record_success(db, akey)
        token = create_session(db, user.id, device_id=request.state.device_id, now=now)
        record_event(db, action="login", result="success", user_id=user.id,
                     device_id=request.state.device_id, source_ip=ip, user_agent=ua)
        db.commit()
    except HTTPException:
        raise
    except AuditError:
        db.rollback()
        raise HTTPException(500, "Internal error")  # fail closed: no session without audit
    response.set_cookie(COOKIE_NAME, token, max_age=int(ABSOLUTE_TIMEOUT.total_seconds()),
                        httponly=True, secure=True, samesite="strict", path="/")
    return {"status": "ok"}


@router.post("/logout")
def logout(request: Request, response: Response, user: AppUser = Depends(current_user),
           token: str | None = Cookie(default=None, alias=COOKIE_NAME),
           db: Session = Depends(get_db)):
    ip, ua = _ctx(request)
    try:
        revoke_session(db, token)
        record_event(db, action="logout", result="success", user_id=user.id,
                     source_ip=ip, user_agent=ua)
        db.commit()
    except AuditError:
        db.rollback()
        raise HTTPException(500, "Internal error")
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"status": "ok"}


@router.get("/me")
def me(user: AppUser = Depends(current_user)):
    return {"email": user.email}


class StepUpRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


@router.post("/step-up")
def step_up(body: StepUpRequest, request: Request,
            ctx=Depends(current_session), db: Session = Depends(get_db)):
    """Re-verify the password before sensitive actions (secret reveal)."""
    session, user = ctx
    now = datetime.now(timezone.utc)
    ip, ua = _ctx(request)
    akey = ratelimit.account_key(user.email)
    try:
        wait = ratelimit.locked_seconds(db, [akey], now)
        if wait:
            record_event(db, action="step_up", result="denied", user_id=user.id,
                         device_id=request.state.device_id, source_ip=ip, user_agent=ua)
            db.commit()
            raise HTTPException(429, "Too many attempts", headers={"Retry-After": str(wait)})
        if not verify_password(user.password_hash, body.password):
            ratelimit.record_failure(db, akey, now, ratelimit.ACCOUNT_THRESHOLD)
            record_event(db, action="step_up", result="failure", user_id=user.id,
                         device_id=request.state.device_id, source_ip=ip, user_agent=ua)
            db.commit()
            raise INVALID
        db.get(UserSession, session.id).step_up_at = now
        record_event(db, action="step_up", result="success", user_id=user.id,
                     device_id=request.state.device_id, source_ip=ip, user_agent=ua)
        db.commit()
    except HTTPException:
        raise
    except AuditError:
        db.rollback()
        raise HTTPException(500, "Internal error")
    return {"status": "ok"}
