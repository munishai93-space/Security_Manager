"""Failed-login throttling with exponential lockout, persisted in the DB."""
import hashlib
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.db.models import LoginThrottle

ACCOUNT_THRESHOLD = 5
IP_THRESHOLD = 20
BASE_LOCK = timedelta(minutes=1)
MAX_LOCK = timedelta(hours=1)
FAILURE_DECAY = timedelta(hours=1)


def account_key(email: str) -> str:
    return "acct:" + hashlib.sha256(email.strip().lower().encode()).hexdigest()[:64]


def ip_key(ip: str) -> str:
    return "ip:" + ip[:45]


def locked_seconds(db: Session, keys: list[str], now: datetime) -> int:
    """Seconds remaining on the longest active lock (0 if none)."""
    rows = db.execute(select(LoginThrottle).where(LoginThrottle.key.in_(keys))).scalars()
    remaining = [(r.locked_until - now).total_seconds() for r in rows
                 if r.locked_until and r.locked_until > now]
    return int(max(remaining)) + 1 if remaining else 0


def record_failure(db: Session, key: str, now: datetime, threshold: int) -> None:
    db.execute(pg_insert(LoginThrottle).values(key=key, failures=0, last_failure_at=now)
               .on_conflict_do_nothing())
    row = db.execute(select(LoginThrottle).where(LoginThrottle.key == key)
                     .with_for_update()).scalar_one()
    if now - row.last_failure_at > FAILURE_DECAY:
        row.failures = 0
    row.failures += 1
    row.last_failure_at = now
    if row.failures >= threshold:
        extra = row.failures - threshold
        row.locked_until = now + min(BASE_LOCK * (2 ** min(extra, 20)), MAX_LOCK)
    db.flush()


def record_success(db: Session, key: str) -> None:
    row = db.get(LoginThrottle, key)
    if row is not None:
        row.failures = 0
        row.locked_until = None
        db.flush()
