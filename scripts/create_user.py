"""Create the single V1 user. Password is read from a prompt, never argv/env/file.
Usage (from repo root, DATABASE_URL set to the app role):
    PYTHONPATH=backend python scripts/create_user.py you@company.com      # or a domain ID: CORP\\name
"""
import getpass
import re
import sys

from sqlalchemy import func, select

from app.audit.service import record_event
from app.auth.passwords import hash_password
from app.db.models import AppUser
from app.db.session import make_engine, make_session_factory

MIN_LEN = 12


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: create_user.py <email>")
        return 2
    email = sys.argv[1].strip().lower()
    if not re.match(r"^[^\s\x00-\x1f\x7f]{3,320}$", email):
        print("Login ID must be 3-320 characters with no spaces (an email or a domain ID like CORP\\name)")
        return 2
    pw = getpass.getpass("Password: ")
    if pw != getpass.getpass("Repeat password: "):
        print("Passwords do not match")
        return 1
    if not (MIN_LEN <= len(pw) <= 1024):
        print(f"Password must be {MIN_LEN}-1024 characters")
        return 1
    with make_session_factory(make_engine())() as db:
        if db.execute(select(func.count()).select_from(AppUser)).scalar_one() > 0:
            print("A user already exists (V1 allows one user)")
            return 1
        user = AppUser(email=email, password_hash=hash_password(pw))
        db.add(user)
        db.flush()
        record_event(db, action="user_create", result="success", user_id=user.id,
                     resource_type="app_user", resource_id=str(user.id))
        db.commit()
    print("User created")
    return 0


if __name__ == "__main__":
    sys.exit(main())
