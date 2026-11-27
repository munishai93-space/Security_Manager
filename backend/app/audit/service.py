"""Append-only, hash-chained audit log.

Only fixed, short fields are accepted (no free-form payload), and any value that
looks like a secret assignment is rejected. Failures raise AuditError so callers
fail closed (e.g. a secret reveal must abort if its audit write fails).
The chain uses SHA-256 from the standard library for tamper evidence only.
"""
import hashlib
import uuid
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.logging import redact
from app.db.models import AuditEvent

GENESIS_HASH = "0" * 64
_ADVISORY_LOCK_KEY = 704_001  # serializes writers so the chain stays linear
_ALLOWED_RESULTS = {"success", "failure", "denied", "attempt"}
_MAX_LEN = {"action": 64, "resource_type": 64, "resource_id": 128,
            "source_ip": 45, "user_agent": 256}


class AuditError(Exception):
    """Generic audit failure. Never includes the offending value."""


def compute_hash(prev_hash: str, e: AuditEvent) -> str:
    parts = [prev_hash, e.ts.astimezone(timezone.utc).isoformat(), str(e.user_id or ""),
             str(e.device_id or ""), e.action, e.resource_type or "", e.resource_id or "",
             e.result, e.source_ip or "", e.user_agent or ""]
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def _validate(**fields: str | None) -> None:
    for name, value in fields.items():
        if value is None:
            continue
        if len(value) > _MAX_LEN[name]:
            raise AuditError(f"audit field too long: {name}")
        if redact(value) != value:
            raise AuditError(f"audit field looks sensitive: {name}")


def record_event(
    db: Session, *, action: str, result: str,
    user_id: uuid.UUID | None = None, device_id: uuid.UUID | None = None,
    resource_type: str | None = None, resource_id: str | None = None,
    source_ip: str | None = None, user_agent: str | None = None,
) -> AuditEvent:
    if not action or result not in _ALLOWED_RESULTS:
        raise AuditError("invalid audit event")
    _validate(action=action, resource_type=resource_type, resource_id=resource_id,
              source_ip=source_ip, user_agent=user_agent)
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _ADVISORY_LOCK_KEY})
        prev = db.execute(
            select(AuditEvent.hash).order_by(AuditEvent.id.desc()).limit(1)
        ).scalar_one_or_none() or GENESIS_HASH
        event = AuditEvent(
            ts=datetime.now(timezone.utc), user_id=user_id, device_id=device_id,
            action=action, resource_type=resource_type, resource_id=resource_id,
            result=result, source_ip=source_ip, user_agent=user_agent,
            prev_hash=prev, hash="",
        )
        event.hash = compute_hash(prev, event)
        db.add(event)
        db.flush()
        return event
    except Exception as exc:  # fail closed, no details leaked
        raise AuditError("audit write failed") from exc


def verify_chain(db: Session) -> bool:
    prev = GENESIS_HASH
    for e in db.execute(select(AuditEvent).order_by(AuditEvent.id)).scalars():
        if e.prev_hash != prev or e.hash != compute_hash(prev, e):
            return False
        prev = e.hash
    return True
