from datetime import timedelta
from functools import lru_cache
from typing import Iterator

from fastapi import Cookie, Depends, HTTPException, Request
from sqlalchemy.orm import Session, sessionmaker

from app.auth.sessions import validate_session
from app.db.models import AppUser, UserSession
from app.db.session import make_engine, make_session_factory

COOKIE_NAME = "sm_session"
STEP_UP_WINDOW = timedelta(minutes=5)  # how long a password re-check stays valid


@lru_cache
def _factory() -> sessionmaker[Session]:
    return make_session_factory(make_engine())


def get_db() -> Iterator[Session]:
    with _factory()() as db:
        yield db


def current_session(
    request: Request,
    token: str | None = Cookie(default=None, alias=COOKIE_NAME),
    db: Session = Depends(get_db),
) -> tuple[UserSession, AppUser]:
    device_id = getattr(request.state, "device_id", None)
    s = validate_session(db, token, device_id=device_id) if device_id else None
    user = db.get(AppUser, s.user_id) if s else None
    if s is None or user is None or user.status != "active":
        raise HTTPException(status_code=401, detail="Not authenticated")
    db.commit()  # persist last_active_at
    return s, user


def current_user(ctx: tuple[UserSession, AppUser] = Depends(current_session)) -> AppUser:
    return ctx[1]
