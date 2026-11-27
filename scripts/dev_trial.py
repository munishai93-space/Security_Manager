"""LOCAL TRIAL HELPER. Fake values only, localhost only. Never use against real data.

    python scripts/dev_trial.py setup     # create trial DB/roles, migrate, add fake user + device
    python scripts/dev_trial.py serve     # run the app on http://127.0.0.1:8000
    python scripts/dev_trial.py demo      # walk through the security rules against the running app
    python scripts/dev_trial.py demo --lockout   # also trigger the failed-login lockout
    python scripts/dev_trial.py audit     # show the latest audit events
    python scripts/dev_trial.py reset     # clear lockouts and sessions

`setup` needs the local PostgreSQL admin login: set PGPASSWORD (and optionally
PGUSER, default "postgres") in your shell first. It is never stored or printed.
"""
import hashlib
import os
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

# ---- fake, trial-only values -----------------------------------------------------
DB = "security_manager_trial"
MIG_ROLE, APP_ROLE = "sm_trial_migrator", "sm_trial_app"
MIG_PW, APP_PW = "trial-fake-migrator-pw", "trial-fake-app-pw"
MIG_URL = f"postgresql+psycopg://{MIG_ROLE}:{MIG_PW}@localhost/{DB}"
APP_URL = f"postgresql+psycopg://{APP_ROLE}:{APP_PW}@localhost/{DB}"
PROXY_SECRET = "trial-only-fake-proxy-secret"
EMAIL, PASSWORD = "trial@example.com", "Trial-Fake-Passw0rd!"
LAPTOP_FP = hashlib.sha256(b"trial-laptop").hexdigest()
STRANGER_FP = hashlib.sha256(b"trial-stranger").hexdigest()
BASE = "http://127.0.0.1:8000"


def _env() -> None:
    os.environ["DATABASE_URL"] = APP_URL
    os.environ["MIGRATION_DATABASE_URL"] = MIG_URL
    os.environ["APP_DB_ROLE"] = APP_ROLE
    os.environ["PROXY_SHARED_SECRET"] = PROXY_SECRET


def setup() -> int:
    import psycopg
    from alembic import command
    from alembic.config import Config
    from psycopg import sql

    _env()
    admin = psycopg.connect(host="localhost", dbname="postgres",
                            user=os.environ.get("PGUSER", "postgres"), autocommit=True)
    with admin.cursor() as cur:
        for role, pw, extra in ((MIG_ROLE, MIG_PW, ""), (APP_ROLE, APP_PW,
                                " NOSUPERUSER NOCREATEDB NOCREATEROLE")):
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (role,))
            if not cur.fetchone():
                cur.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}" + extra)
                            .format(sql.Identifier(role), sql.Literal(pw)))
        cur.execute("SELECT 1 FROM pg_database WHERE datname=%s", (DB,))
        if not cur.fetchone():
            cur.execute(sql.SQL("CREATE DATABASE {} OWNER {}")
                        .format(sql.Identifier(DB), sql.Identifier(MIG_ROLE)))
    admin.close()
    with psycopg.connect(host="localhost", dbname=DB, user=os.environ.get("PGUSER", "postgres"),
                         autocommit=True) as c:
        c.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        c.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(APP_ROLE)))
        c.execute(sql.SQL("GRANT ALL ON SCHEMA public TO {}").format(sql.Identifier(MIG_ROLE)))
    command.upgrade(Config(str(ROOT / "backend" / "alembic.ini")), "head")

    from sqlalchemy import select
    from app.auth.passwords import hash_password
    from app.db.models import AppUser, Device
    from app.db.session import make_engine, make_session_factory
    with make_session_factory(make_engine())() as db:
        user = db.execute(select(AppUser).where(AppUser.email == EMAIL)).scalar_one_or_none()
        if user is None:
            user = AppUser(email=EMAIL, password_hash=hash_password(PASSWORD))
            db.add(user)
            db.flush()
        if not db.execute(select(Device).where(Device.cert_fingerprint == LAPTOP_FP)).first():
            db.add(Device(name="trial laptop", owner_user_id=user.id, status="trusted",
                          cert_fingerprint=LAPTOP_FP))
        db.commit()
    print("Setup done. Fake login:", EMAIL, "/", PASSWORD)
    print("Next: python scripts/dev_trial.py serve   (then, in a 2nd window: ... demo)")
    return 0


def serve() -> int:
    _env()
    print(f"Serving on {BASE}  (Ctrl+C to stop)")
    return subprocess.call([sys.executable, "-m", "uvicorn", "app.main:app", "--app-dir",
                            str(ROOT / "backend"), "--host", "127.0.0.1", "--port", "8000"])


def demo(lockout: bool) -> int:
    import httpx
    _env()
    from app.db.models import AppUser
    from app.db.session import make_engine, make_session_factory
    from app.devices.service import create_pending_device
    from sqlalchemy import select

    hdr = lambda fp, secret=PROXY_SECRET: {k: v for k, v in {  # noqa: E731
        "x-proxy-auth": secret, "x-client-cert-fingerprint": fp}.items() if v}
    ok = True

    def check(title: str, got: int, want: int, note: str = "") -> None:
        nonlocal ok
        good = got == want
        ok &= good
        print(f"  [{'OK' if good else 'FAIL'}] {title}: HTTP {got}" + (f"  ({note})" if note else ""))

    with httpx.Client(base_url=BASE, timeout=10) as c:
        print("1. Device rules")
        check("health check is open", c.get("/health").status_code, 200)
        check("no device identity -> denied", c.get("/auth/me").status_code, 403)
        check("unregistered device -> denied", c.get("/auth/me", headers=hdr(STRANGER_FP)).status_code, 403)
        check("wrong proxy secret -> denied",
              c.get("/auth/me", headers=hdr(LAPTOP_FP, "wrong")).status_code, 403)

        print("2. Login rules (trusted laptop)")
        h = hdr(LAPTOP_FP)
        r1 = c.post("/auth/login", headers=h, json={"email": EMAIL, "password": "wrong-password-1"})
        r2 = c.post("/auth/login", headers=h, json={"email": "nobody@example.com", "password": "x"})
        check("wrong password", r1.status_code, 401)
        check("unknown user gives the SAME answer", r2.status_code, 401,
              "same" if r1.json() == r2.json() else "DIFFERENT!")
        r = c.post("/auth/login", headers=h, json={"email": EMAIL, "password": PASSWORD})
        check("correct password", r.status_code, 200)
        flags = r.headers.get("set-cookie", "").lower()
        print("  cookie flags:", ", ".join(f for f in ("httponly", "secure", "samesite=strict") if f in flags))
        token = r.cookies.get("sm_session") or flags.split("sm_session=")[1].split(";")[0]
        ck = {**h, "cookie": f"sm_session={token}"}
        check("who am I (with session)", c.get("/auth/me", headers=ck).status_code, 200)
        check("who am I (no session)", c.get("/auth/me", headers=h).status_code, 401)
        stranger = {**hdr(STRANGER_FP), "cookie": f"sm_session={token}"}
        check("stolen cookie from an unregistered device", c.get("/auth/me", headers=stranger).status_code, 403)
        check("logout", c.post("/auth/logout", headers=ck).status_code, 200)
        check("old cookie after logout", c.get("/auth/me", headers=ck).status_code, 401)

        print("3. Enrolling a new device (one-time code)")
        new_fp = hashlib.sha256(f"trial-new-{uuid.uuid4()}".encode()).hexdigest()
        with make_session_factory(make_engine())() as db:
            user = db.execute(select(AppUser).where(AppUser.email == EMAIL)).scalar_one()
            _, code = create_pending_device(db, user.id, "trial phone-or-pc")
            db.commit()
        check("new device before enrolling", c.get("/auth/me", headers=hdr(new_fp)).status_code, 403)
        check("enroll with wrong code", c.post("/devices/enroll", headers=hdr(new_fp),
              json={"code": "wrong-code-0123456789"}).status_code, 400)
        check("enroll with the real one-time code", c.post("/devices/enroll", headers=hdr(new_fp),
              json={"code": code}).status_code, 200)
        check("same code used again", c.post("/devices/enroll", headers=hdr(new_fp),
              json={"code": code}).status_code, 403, "device is already registered")
        check("new device can now log in", c.post("/auth/login", headers=hdr(new_fp),
              json={"email": EMAIL, "password": PASSWORD}).status_code, 200)

        if lockout:
            print("4. Lockout")
            for _ in range(5):
                c.post("/auth/login", headers=h, json={"email": EMAIL, "password": "wrong-password-2"})
            r = c.post("/auth/login", headers=h, json={"email": EMAIL, "password": PASSWORD})
            check("correct password while locked out", r.status_code, 429,
                  f"retry after {r.headers.get('retry-after')}s; run 'reset' to clear")
    print("\nALL OK" if ok else "\nSOME CHECKS FAILED")
    return 0 if ok else 1


def _migrator_session():
    _env()
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    return Session(create_engine(MIG_URL))


def reset() -> int:
    from sqlalchemy import text
    with _migrator_session() as db:
        db.execute(text("DELETE FROM login_throttle"))
        db.execute(text("DELETE FROM session"))
        db.commit()
    print("Lockouts and sessions cleared.")
    return 0


def audit() -> int:
    from sqlalchemy import text
    with _migrator_session() as db:
        rows = db.execute(text("SELECT ts, action, result, resource_type, source_ip FROM audit_event "
                               "ORDER BY id DESC LIMIT 20")).all()
    print(f"{'time (UTC)':<20} {'action':<16} {'result':<8} detail")
    for ts, action, result, rtype, ip in reversed(rows):
        print(f"{ts:%Y-%m-%d %H:%M:%S}  {action:<16} {result:<8} {rtype or ''} {ip or ''}")
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit({"setup": setup, "serve": serve, "reset": reset, "audit": audit,
              "demo": lambda: demo("--lockout" in sys.argv)}.get(cmd, lambda: print(__doc__) or 2)())
