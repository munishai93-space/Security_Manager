"""Reset the owner's password (run ON THE SERVER; DATABASE_URL = app role).
The new password is read from a prompt (never argv/env/file). All sessions are revoked.
    PYTHONPATH=backend python scripts/reset_password.py you@example.com
"""
import getpass
import sys
from datetime import datetime, timezone

from sqlalchemy import select, update

from app.audit.service import record_event
from app.auth.passwords import hash_password
from app.db.models import AppUser, UserSession
from app.db.session import make_engine, make_session_factory

MIN_LEN = 12


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: reset_password.py <email>")
        return 2
    pw = getpass.getpass("New password: ")
    if pw != getpass.getpass("Repeat new password: "):
        print("Passwords do not match")
        return 1
    if not (MIN_LEN <= len(pw) <= 1024):
        print(f"Password must be {MIN_LEN}-1024 characters")
        return 1
    with make_session_factory(make_engine())() as db:
        user = db.execute(select(AppUser).where(AppUser.email == sys.argv[1].strip().lower())).scalar_one_or_none()
        if user is None:
            print("No such user")
            return 1
        user.password_hash = hash_password(pw)
        db.execute(update(UserSession).where(UserSession.user_id == user.id,
                                             UserSession.revoked_at.is_(None))
                   .values(revoked_at=datetime.now(timezone.utc)))
        record_event(db, action="password_reset", result="success", user_id=user.id,
                     resource_type="app_user", resource_id=str(user.id))
        db.commit()
    print("Password updated; all sessions revoked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
