"""Server-side sessions. The raw token only lives in the client cookie;
the database stores its SHA-256 hash."""
import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import UserSession

IDLE_TIMEOUT = timedelta(minutes=15)
ABSOLUTE_TIMEOUT = timedelta(hours=8)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def create_session(db: Session, user_id: uuid.UUID, device_id: uuid.UUID | None = None,
                   now: datetime | None = None) -> str:
    now = now or _now()
    token = secrets.token_urlsafe(32)
    db.add(UserSession(id=_hash(token), user_id=user_id, device_id=device_id,
                       created_at=now, last_active_at=now, expires_at=now + ABSOLUTE_TIMEOUT))
    db.flush()
    return token


def validate_session(db: Session, token: str | None, now: datetime | None = None,
                     device_id: uuid.UUID | None = None) -> UserSession | None:
    if not token or len(token) > 128:
        return None
    now = now or _now()
    s = db.execute(select(UserSession).where(UserSession.id == _hash(token))).scalar_one_or_none()
    if s is None or s.revoked_at is not None:
        return None
    if device_id is not None and s.device_id != device_id:
        return None  # session is bound to the device that created it
    if now >= s.expires_at or now - s.last_active_at >= IDLE_TIMEOUT:
        return None
    s.last_active_at = now
    db.flush()
    return s


def revoke_session(db: Session, token: str | None, now: datetime | None = None) -> UserSession | None:
    if not token or len(token) > 128:
        return None
    s = db.execute(select(UserSession).where(UserSession.id == _hash(token))).scalar_one_or_none()
    if s is not None and s.revoked_at is None:
        s.revoked_at = now or _now()
        db.flush()
        return s
    return None
