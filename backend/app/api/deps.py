from functools import lru_cache
from typing import Iterator

from fastapi import Cookie, Depends, HTTPException, Request
from sqlalchemy.orm import Session, sessionmaker

from app.auth.sessions import validate_session
from app.db.models import AppUser
from app.db.session import make_engine, make_session_factory

COOKIE_NAME = "sm_session"


@lru_cache
def _factory() -> sessionmaker[Session]:
    return make_session_factory(make_engine())


def get_db() -> Iterator[Session]:
    with _factory()() as db:
        yield db


def current_user(
    request: Request,
    token: str | None = Cookie(default=None, alias=COOKIE_NAME),
    db: Session = Depends(get_db),
) -> AppUser:
    s = validate_session(db, token, device_id=getattr(request.state, "device_id", None))
    if getattr(request.state, "device_id", None) is None:
        s = None  # a device identity is always required
    user = db.get(AppUser, s.user_id) if s else None
    if s is None or user is None or user.status != "active":
        raise HTTPException(status_code=401, detail="Not authenticated")
    db.commit()  # persist last_active_at
    return user
