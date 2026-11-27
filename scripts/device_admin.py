"""Server-side device administration (run on the server, DATABASE_URL = app role).
    PYTHONPATH=backend python scripts/device_admin.py create-device "Work laptop"
Prints a one-time enrollment code (valid 15 minutes). Only its hash is stored.
"""
import sys

from sqlalchemy import select

from app.audit.service import record_event
from app.db.models import AppUser
from app.db.session import make_engine, make_session_factory
from app.devices.service import create_pending_device


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] != "create-device":
        print('usage: device_admin.py create-device "<device name>"')
        return 2
    with make_session_factory(make_engine())() as db:
        user = db.execute(select(AppUser)).scalars().first()
        if user is None:
            print("No user exists; run create_user.py first")
            return 1
        dev, code = create_pending_device(db, user.id, sys.argv[2])
        record_event(db, action="device_create", result="success", user_id=user.id,
                     resource_type="device", resource_id=str(dev.id))
        db.commit()
    print(f"Device id: {dev.id}")
    print(f"One-time enrollment code (15 min, shown once): {code}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
