from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import current_user, get_db
from app.db.models import AppUser, AuditEvent

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("")
def list_events(limit: int = Query(50, ge=1, le=200), before_id: int | None = Query(None, ge=1),
                action: str | None = Query(None, max_length=64, pattern=r"^[a-z_]+$"),
                result: Literal["success", "failure", "denied", "attempt"] | None = None,
                user: AppUser = Depends(current_user), db: Session = Depends(get_db)):
    """Read-only audit view. V1 has a single user, so all events (including denied attempts
    that have no user) are visible; multi-user will need scoping."""
    q = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)
    if before_id:
        q = q.where(AuditEvent.id < before_id)
    if action:
        q = q.where(AuditEvent.action == action)
    if result:
        q = q.where(AuditEvent.result == result)
    rows = list(db.execute(q).scalars())
    return {"events": [{"id": e.id, "ts": e.ts, "action": e.action, "result": e.result,
                        "resource_type": e.resource_type, "resource_id": e.resource_id,
                        "source_ip": e.source_ip} for e in rows],
            "next_before_id": rows[-1].id if len(rows) == limit else None}
