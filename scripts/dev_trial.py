"""LOCAL TRIAL HELPER. Fake values only, localhost only. Never use against real data.

    python scripts/dev_trial.py setup     # create trial DB/roles/key, migrate, add fake user + device
    python scripts/dev_trial.py serve     # run the app (+ browser stand-in proxy) -> http://127.0.0.1:8080
    python scripts/dev_trial.py serve --lan             # ALSO open real mutual-TLS access for other devices on your network
    python scripts/dev_trial.py device-cert "Phone"      # issue a certificate file (.p12) for another physical device
    python scripts/dev_trial.py demo      # walk through the security rules against the running app
    python scripts/dev_trial.py demo --lockout   # also trigger the failed-login lockout
    python scripts/dev_trial.py audit     # show the latest audit events
    python scripts/dev_trial.py reset     # clear lockouts, sessions, pending + extra trial devices
    python scripts/dev_trial.py user      # set YOUR login ID (email or domain ID) and password
    python scripts/dev_trial.py user --default   # back to the fake trial login
    python scripts/dev_trial.py stop      # stop the private trial database

The helper runs its OWN private PostgreSQL (data in .trial_pg/, port 5544, fake trial-only
password) using the PostgreSQL programs you already have installed. It needs no admin rights,
no passwords from you, and never touches an installed PostgreSQL service.
Advanced: set TRIAL_PG_PORT (and PGPASSWORD) to use an existing PostgreSQL server instead.
"""
import glob
import hashlib
import os
import shutil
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
HOME = Path(os.environ.get("TRIAL_HOME", ROOT))          # where trial-only files live (git-ignored)
PG_DIR = HOME / ".trial_pg"                               # private trial database files
EXTERNAL_PG = "TRIAL_PG_PORT" in os.environ                # advanced: use an existing server
PG_ADMIN_PW = "trial-fake-pg-admin-pw"                     # private trial cluster only (fake)
PGHOST, PGPORT = "127.0.0.1", os.environ.get("TRIAL_PG_PORT", "5544")
MIG_URL = f"postgresql+psycopg://{MIG_ROLE}:{MIG_PW}@{PGHOST}:{PGPORT}/{DB}?connect_timeout=10"
APP_URL = f"postgresql+psycopg://{APP_ROLE}:{APP_PW}@{PGHOST}:{PGPORT}/{DB}?connect_timeout=10"
PROXY_SECRET = "trial-only-fake-proxy-secret"
EMAIL, PASSWORD = "trial@example.com", "Trial-Fake-Passw0rd!"
LAPTOP_FP = hashlib.sha256(b"trial-laptop").hexdigest()
STRANGER_FP = hashlib.sha256(b"trial-stranger").hexdigest()
# Stand-ins for extra devices: not trusted until you add them in the app and enroll them
EXTRA_DEVICES = [(8081, hashlib.sha256(b"trial-device-2").hexdigest()),
                 (8082, hashlib.sha256(b"trial-device-3").hexdigest())]
BASE = "http://127.0.0.1:8000"


KEYRING = HOME / ".trial_keys"  # git-ignored, trial-only key


def _ensure_trial_key() -> None:
    import base64
    KEYRING.mkdir(parents=True, exist_ok=True)
    key = KEYRING / "trial.key"
    if not key.exists():
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(base64.b64encode(os.urandom(32)).decode())


def _env() -> None:
    os.environ["KEYRING_DIR"] = str(KEYRING)
    os.environ["ACTIVE_KEY_ID"] = "trial"
    os.environ["DATABASE_URL"] = APP_URL
    os.environ["MIGRATION_DATABASE_URL"] = MIG_URL
    os.environ["APP_DB_ROLE"] = APP_ROLE
    os.environ["PROXY_SHARED_SECRET"] = PROXY_SECRET
    os.environ["TRIAL_HINT"] = "1"  # friendlier ACCESS DENIED text, trial only


def _say(msg: str) -> None:
    print(msg, flush=True)


def _exe(bindir: Path, name: str) -> str:
    return str(bindir / (name + (".exe" if os.name == "nt" else "")))


def _find_pg_bin() -> Path | None:
    """Locate PostgreSQL's programs (initdb, pg_ctl) from an existing installation."""
    if os.environ.get("PG_BIN"):
        return Path(os.environ["PG_BIN"])
    found = shutil.which("pg_ctl")
    if found:
        return Path(found).parent
    exe = "pg_ctl.exe" if os.name == "nt" else "pg_ctl"
    patterns = (["C:/Program Files/PostgreSQL/*/bin/", "C:/Program Files (x86)/PostgreSQL/*/bin/"]
                if os.name == "nt" else ["/usr/lib/postgresql/*/bin/", "/usr/local/pgsql/bin/",
                                         "/opt/homebrew/opt/postgresql*/bin/"])
    hits = sorted((h for pat in patterns for h in glob.glob(pat + exe)),
                  key=lambda x: [int(n) if n.isdigit() else 0 for n in __import__("re").findall(r"\d+", x)])
    return Path(hits[-1]).parent if hits else None


def _admin_kwargs(dbname: str = "postgres") -> dict:
    kw = dict(host=PGHOST, port=PGPORT, dbname=dbname, autocommit=True, connect_timeout=10,
              user=os.environ.get("PGUSER", "postgres"))
    if not EXTERNAL_PG:
        kw["password"] = PG_ADMIN_PW
    return kw


def _pg_running() -> bool:
    import psycopg
    try:
        psycopg.connect(**{**_admin_kwargs(), "connect_timeout": 2}).close()
        return True
    except psycopg.Error:
        return False


def _ensure_pg() -> bool:
    """Create (first run) and start the private trial PostgreSQL. No admin rights needed."""
    if EXTERNAL_PG or _pg_running():
        return True
    bindir = _find_pg_bin()
    if bindir is None or not Path(_exe(bindir, "initdb")).exists():
        _say("ERROR: could not find PostgreSQL's programs (initdb / pg_ctl) on this computer.")
        _say("  Install PostgreSQL 16 from postgresql.org (defaults are fine), or set PG_BIN to its 'bin' folder, e.g.")
        _say('    set "PG_BIN=C:\\Program Files\\PostgreSQL\\16\\bin"')
        return False
    if not (PG_DIR / "PG_VERSION").exists():
        _say("First run: creating a private trial database in %s (no admin rights, no passwords needed)..." % PG_DIR)
        HOME.mkdir(parents=True, exist_ok=True)
        pwfile = HOME / ".trial_pg_pw.tmp"
        pwfile.write_text(PG_ADMIN_PW)
        try:
            r = subprocess.run([_exe(bindir, "initdb"), "-D", str(PG_DIR), "-U", "postgres", "-A",
                                "scram-sha-256", "--pwfile", str(pwfile), "-E", "UTF8", "--locale=C"],
                               capture_output=True, text=True, timeout=300)
        finally:
            pwfile.unlink(missing_ok=True)
        if r.returncode != 0:
            _say("ERROR: initdb failed:\n" + (r.stderr or r.stdout).strip()[-600:])
            if "administrative" in (r.stderr + r.stdout).lower():
                _say("  -> Use a NORMAL Command Prompt (not 'Run as administrator'); PostgreSQL refuses to run with admin rights.")
            shutil.rmtree(PG_DIR, ignore_errors=True)
            return False
    _say(f"Starting the private trial database on port {PGPORT}...")
    subprocess.run([_exe(bindir, "pg_ctl"), "-D", str(PG_DIR), "-o",
                    f"-p {PGPORT} -c listen_addresses=127.0.0.1"
                    + ("" if os.name == "nt" else " -c unix_socket_directories="),  # TCP only
                    "-l", str(PG_DIR / "server.log"),
                    "-w", "-t", "60", "start"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=120)
    if _pg_running():
        return True
    _say(f"ERROR: the private trial database did not start (port {PGPORT} busy?). Last log lines:")
    log = PG_DIR / "server.log"
    if log.exists():
        _say("  " + "\n  ".join(log.read_text(errors="replace").strip().splitlines()[-6:]))
    _say("  If another program uses port %s, pick a free one:  set TRIAL_PG_PORT=5545  (then use 'setup' again)." % PGPORT)
    return False


def stop() -> int:
    bindir = _find_pg_bin()
    if EXTERNAL_PG or bindir is None or not (PG_DIR / "PG_VERSION").exists():
        print("Nothing to stop.")
        return 0
    subprocess.run([_exe(bindir, "pg_ctl"), "-D", str(PG_DIR), "-m", "fast", "stop"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    print("Private trial database stopped. It starts again automatically with 'serve'.")
    return 0


def _db_help(e: Exception) -> int:
    _say("\nERROR: could not talk to the trial database at %s port %s." % (PGHOST, PGPORT))
    _say("  - Run the command again; the helper starts its private database automatically.")
    _say("  - If it keeps failing, send me the technical detail below.")
    _say("  - Technical detail: " + type(e).__name__ + ": " + str(e).strip().splitlines()[0][:200])
    return 1


def setup() -> int:
    import psycopg
    from alembic import command
    from alembic.config import Config
    from psycopg import sql

    _env()
    _ensure_trial_key()
    try:
        _say(f"1/4 Connecting to the trial database on {PGHOST}:{PGPORT} (gives up after 10 s)...")
        admin = psycopg.connect(**_admin_kwargs())
        _say("2/4 Creating the trial roles and database...")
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
        with psycopg.connect(**_admin_kwargs(DB)) as c:
            c.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
            c.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(APP_ROLE)))
            c.execute(sql.SQL("GRANT ALL ON SCHEMA public TO {}").format(sql.Identifier(MIG_ROLE)))
        _say("3/4 Creating the tables (migrations)...")
        command.upgrade(Config(str(ROOT / "backend" / "alembic.ini")), "head")
    except Exception as e:  # connection/authentication problems
        if isinstance(e, (psycopg.OperationalError, psycopg.errors.Error)) or \
                type(e).__name__ in ("OperationalError", "ProgrammingError"):
            return _db_help(e)
        raise

    _say("4/4 Creating the fake user and trusted device (password hashing takes a few seconds)...")
    from sqlalchemy import select
    from app.auth.passwords import hash_password
    from app.db.models import AppUser, Device
    from app.db.session import make_engine, make_session_factory
    with make_session_factory(make_engine())() as db:
        user = db.execute(select(AppUser).order_by(AppUser.created_at)).scalars().first()
        if user is None:
            user = AppUser(email=EMAIL, password_hash=hash_password(PASSWORD))
            db.add(user)
            db.flush()
        if not db.execute(select(Device).where(Device.cert_fingerprint == LAPTOP_FP)).first():
            from datetime import datetime, timezone
            db.add(Device(name="trial laptop", owner_user_id=user.id, status="trusted",
                          cert_fingerprint=LAPTOP_FP, registered_at=datetime.now(timezone.utc)))
        db.commit()
    _say("Setup done. Fake login: " + EMAIL + " / " + PASSWORD + "   (set your own with: python scripts\\dev_trial.py user)")
    _say("Next: python scripts/dev_trial.py serve   (then open http://127.0.0.1:8080/)")
    return 0


def set_login(login_id: str, password: str) -> None:
    """Create the trial owner or change their login ID + password (keeps all their data)."""
    import re
    from datetime import datetime, timezone
    from sqlalchemy import select, update
    from app.auth.passwords import hash_password
    from app.db.models import AppUser, UserSession
    from app.db.session import make_engine, make_session_factory
    login_id = login_id.strip().lower()
    if not re.match(r"^[^\s\x00-\x1f\x7f]{3,320}$", login_id):
        raise ValueError("Login ID must be 3-320 characters with no spaces (email or domain ID).")
    short_ok = os.environ.get("TRIAL_ALLOW_SHORT_PASSWORD") == "1"   # local trial only, explicit opt-in
    min_len = 8 if short_ok else 12
    if not (min_len <= len(password) <= 1024):
        raise ValueError(f"Password must be {min_len}-1024 characters."
                         + ("" if short_ok else "  (Local trial only: to allow 8+ characters, first run:  set TRIAL_ALLOW_SHORT_PASSWORD=1 )"))
    if len(password) < 12:
        print("WARNING: that password is short and easy to guess. Fine for a local trial on this computer only.")
    with make_session_factory(make_engine())() as db:
        user = db.execute(select(AppUser).order_by(AppUser.created_at)).scalars().first()
        if user is None:
            db.add(AppUser(email=login_id, password_hash=hash_password(password)))
        else:
            user.email, user.password_hash, user.status = login_id, hash_password(password), "active"
            db.execute(update(UserSession).where(UserSession.user_id == user.id,
                                                 UserSession.revoked_at.is_(None))
                       .values(revoked_at=datetime.now(timezone.utc)))
        db.commit()


def user_cmd(default: bool) -> int:
    import getpass
    _env()
    try:
        if default:
            set_login(EMAIL, PASSWORD)
            print("Login reset to the fake trial login: " + EMAIL + " / " + PASSWORD)
            return 0
        print("Set YOUR login for this local trial. The password is typed hidden and stored only as a hash.")
        login_id = input("Login ID (email or domain ID, e.g. name@company.com or CORP\\name): ")
        pw = getpass.getpass("Password (at least 12 characters): ")
        if pw != getpass.getpass("Repeat password: "):
            print("Passwords do not match.")
            return 1
        set_login(login_id, pw)
    except ValueError as e:
        print("ERROR: " + str(e))
        return 1
    print("Done. Sign in with your login ID and password. (The 'demo' command needs the fake login: use 'user --default'.)")
    return 0


def _proxy_handler(get_fingerprint):
    """Request handler that plays the real reverse proxy: forwards to the app and adds the
    trusted-device headers. `get_fingerprint(handler)` says which device this connection is."""
    import http.server
    import httpx

    drop = {"host", "content-length", "connection", "x-proxy-auth", "x-client-cert-fingerprint",
            "x-forwarded-for", "accept-encoding"}
    client = httpx.Client(base_url=BASE, timeout=30, trust_env=False)

    class Handler(http.server.BaseHTTPRequestHandler):
        def _forward(self):
            n = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(n) if n else None
            headers = {k: v for k, v in self.headers.items() if k.lower() not in drop}
            headers.update({"host": self.headers.get("host", ""), "x-proxy-auth": PROXY_SECRET,
                            "x-client-cert-fingerprint": get_fingerprint(self),
                            "x-forwarded-for": self.client_address[0]})
            try:
                r = client.request(self.command, self.path, content=body, headers=headers)
            except httpx.TransportError:
                msg = b"The app is not running on port 8000. Check the first error in the window running 'serve'."
                self.send_response(502)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
                return
            self.send_response(r.status_code)
            for k, v in r.headers.multi_items():
                if k.lower() not in ("content-length", "transfer-encoding", "connection", "content-encoding"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(r.content)))
            self.end_headers()
            self.wfile.write(r.content)

        do_GET = do_POST = do_PATCH = do_DELETE = _forward

        def log_message(self, *args):  # keep the console quiet
            pass

    return Handler


def _stand_in_proxy(port: int = 8080, fingerprint: str = LAPTOP_FP, block: bool = True):
    """TRIAL ONLY, this computer only (127.0.0.1): acts as ONE fixed device for the browser."""
    import http.server
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port),
                                             _proxy_handler(lambda _h: fingerprint))
    if block:
        server.serve_forever()
    else:
        import threading
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


CA_DIR = HOME / ".trial_ca"                       # trial CA + device certificates (git-ignored)
LAN_PORT = int(os.environ.get("TRIAL_LAN_PORT", "8443"))


def _start_lan() -> None:
    """Real mutual TLS on the local network: only devices holding a certificate from the trial CA connect."""
    import trial_lan
    names = trial_lan.lan_names(os.environ.get("TRIAL_LAN_NAMES", ""))
    ctx = trial_lan.make_ssl_context(CA_DIR, names)
    trial_lan.serve_lan(ctx, "0.0.0.0", LAN_PORT, _proxy_handler)
    host = next((n for n in names if n.count(".") == 3 and not n.startswith("127.")), names[-1])
    print(f"\nLAN mode (mutual TLS): other devices on your network use  https://{host}:{LAN_PORT}/")
    print("  - Each device needs its own certificate:  python scripts\\dev_trial.py device-cert \"Phone\"")
    print(f"  - Each device should trust the trial CA file:  {CA_DIR / 'ca.crt'}  (or click through the browser warning)")
    print("  - Then: Devices > Add a device in the app, and on the new device open  https://%s:%s/ui/enroll.html" % (host, LAN_PORT))
    print("  - Windows may ask to allow Python through the firewall: allow PRIVATE networks only.")
    print("  - Only use this on a network you trust. Without a certificate from the trial CA nothing connects.")


def device_cert_cmd(name: str) -> int:
    import trial_lan
    if not name:
        print('usage: python scripts\\dev_trial.py device-cert "Phone"')
        return 2
    p12, password, fp = trial_lan.issue_device_cert(CA_DIR, name)
    print(f"Certificate file for \"{name}\":\n   {p12}")
    print(f"Import password (shown once, type it when importing):\n   {password}")
    print(f"Fingerprint: {fp}")
    print("Next: copy that .p12 file to the device (USB, AirDrop, a private share) and import it, and install the CA file:")
    print(f"   {CA_DIR / 'ca.crt'}")
    print("  Windows: double-click the .p12 (Current User) and the .crt (install into Trusted Root Certification Authorities).")
    print("  Android: Settings > Security > Install a certificate (CA, then user/VPN & apps). iPhone: install both as profiles, then enable the CA in Settings > General > About > Certificate Trust Settings.")
    print("Delete the .p12 from shared places when the device has it. Anyone with the file + password could pose as that device.")
    return 0


def _preflight() -> bool:
    """Refuse to start if the trial database or the trusted trial device is missing."""
    from sqlalchemy import select
    from app.db.models import Device
    from app.db.session import make_engine, make_session_factory
    try:
        with make_session_factory(make_engine())() as db:
            ok = db.execute(select(Device).where(Device.cert_fingerprint == LAPTOP_FP,
                                                 Device.status == "trusted")).first() is not None
    except Exception as e:
        print("ERROR: cannot use the trial database (%s)." % type(e).__name__)
        print("  Run:  python scripts\\dev_trial.py setup      then run 'serve' again.")
        return False
    if not ok:
        print("ERROR: the trusted trial device is missing. Run:  python scripts\\dev_trial.py setup")
        return False
    return True


def serve(lan: bool = False) -> int:
    import time
    import httpx
    _env()
    if not _preflight():
        return 1
    app = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--app-dir",
                            str(ROOT / "backend"), "--host", "127.0.0.1", "--port", "8000"])
    try:  # whatever happens below, never leave the app running in the background
        for _ in range(60):  # wait up to ~30 s for the app to answer
            if app.poll() is not None:
                print("\nERROR: the app exited during startup (exit code %s)." % app.returncode)
                print("Read the error printed just above this message; that is the real cause.")
                print("Common causes: port 8000 is already in use (close other copies of this helper), "
                      "or the pip install did not finish.")
                return 1
            try:
                if httpx.get(f"{BASE}/health", timeout=1, trust_env=False).status_code == 200:
                    break
            except httpx.TransportError:
                pass
            time.sleep(0.5)
        else:
            print("ERROR: the app did not become ready in 30 seconds.")
            return 1
        print("App on http://127.0.0.1:8000 (API, device headers required)")
        print("Browser stand-in proxy: open  http://127.0.0.1:8080/   (Ctrl+C to stop both)")
        print(f"Sign in with your login ({EMAIL} / {PASSWORD} unless you ran 'user'; fake, trial only)")
        for port, fp in EXTRA_DEVICES:
            _stand_in_proxy(port, fp, block=False)
        print("Extra trial devices (not trusted until you add and enroll them under Devices):")
        for n, (port, _fp) in enumerate(EXTRA_DEVICES, start=2):
            print(f"   device {n}: http://127.0.0.1:{port}/ui/enroll.html")
        if lan:
            _start_lan()
        try:
            _stand_in_proxy()
        except KeyboardInterrupt:
            pass
        return 0
    finally:
        if app.poll() is None:
            app.terminate()


def demo(lockout: bool) -> int:
    import httpx
    _env()
    from app.db.models import AppUser
    from app.db.session import make_engine, make_session_factory
    from app.devices.service import create_pending_device
    from sqlalchemy import select

    with make_session_factory(make_engine())() as db:
        owner = db.execute(select(AppUser).order_by(AppUser.created_at)).scalars().first()
    if owner is None or owner.email != EMAIL:
        print("The scripted demo needs the fake trial login. Run:  python scripts\\dev_trial.py user --default")
        return 1

    hdr = lambda fp, secret=PROXY_SECRET: {k: v for k, v in {  # noqa: E731
        "x-proxy-auth": secret, "x-client-cert-fingerprint": fp}.items() if v}
    ok = True

    def check(title: str, got: int, want: int, note: str = "") -> None:
        nonlocal ok
        good = got == want
        ok &= good
        print(f"  [{'OK' if good else 'FAIL'}] {title}: HTTP {got}" + (f"  ({note})" if note else ""))

    with httpx.Client(base_url=BASE, timeout=10, trust_env=False) as c:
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

        print("4. VMs, secrets and the reveal flow (new device session)")
        nh = hdr(new_fp)
        lr = c.post("/auth/login", headers=nh, json={"email": EMAIL, "password": PASSWORD})
        nck = {**nh, "cookie": f"sm_session={lr.cookies.get('sm_session') or lr.headers['set-cookie'].split('sm_session=')[1].split(';')[0]}"}
        name = f"trial-{uuid.uuid4().hex[:6]}"
        vm = c.post("/vms", headers=nck, json={"name": name, "hostname": "trial.example.internal",
                    "ip_address": "10.1.0.5", "environment": "development"})
        check("add a VM", vm.status_code, 201)
        vid = vm.json()["id"]
        check("change its IP", c.patch(f"/vms/{vid}", headers=nck, json={"ip_address": "10.1.0.9",
              "ip_change_reason": "trial move"}).status_code, 200)
        hist = c.get(f"/vms/{vid}/ip-history", headers=nck).json()
        check("IP history has both entries", len(hist), 2, f"{hist[0]['new_ip']} -> {hist[1]['new_ip']}")
        check("notes that look like a password are refused", c.post("/vms", headers=nck, json={
              "name": name + "x", "hostname": "x.example", "ip_address": "10.1.0.6", "environment": "test",
              "notes": "password=hunter2-fake"}).status_code, 422)
        fake = "TRIAL-FAKE-SECRET-VALUE"
        sec = c.post("/secrets", headers=nck, json={"name": name, "type": "password", "environment": "development",
                     "vm_id": vid, "value": fake})
        check("store a secret (encrypted)", sec.status_code, 201)
        sid = sec.json()["id"]
        print("  the API response contains the value:", fake in sec.text, "(must be False)")
        check("reveal WITHOUT password re-check", c.post(f"/secrets/{sid}/reveal", headers=nck).status_code, 403, "step-up required")
        check("step-up with wrong password", c.post("/auth/step-up", headers=nck, json={"password": "wrong-pw-123456"}).status_code, 401)
        check("step-up with the right password", c.post("/auth/step-up", headers=nck, json={"password": PASSWORD}).status_code, 200)
        rv = c.post(f"/secrets/{sid}/reveal", headers=nck)
        check("reveal now works", rv.status_code, 200, "value matches" if rv.json().get("value") == fake else "VALUE DIFFERS")
        check("delete the VM while it still has a secret", c.delete(f"/vms/{vid}", headers=nck).status_code, 409)

        if lockout:
            print("5. Lockout")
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
        # Also free the extra stand-in devices (ports 8081/8082) and drop pending ones, so adding
        # devices can be tried again. The main trial laptop is never touched.
        fps = [fp for _port, fp in EXTRA_DEVICES]
        db.execute(text("DELETE FROM device_enrollment WHERE device_id IN (SELECT id FROM device "
                        "WHERE status = 'pending' OR cert_fingerprint = ANY(:fps))"), {"fps": fps})
        db.execute(text("DELETE FROM device WHERE status = 'pending' OR cert_fingerprint = ANY(:fps)"),
                   {"fps": fps})
        db.commit()
    print("Lockouts, sessions, pending devices and the extra trial devices (ports 8081/8082) cleared.")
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


def _check_deps() -> bool:
    """Fail early with a plain message when the install step was skipped or failed."""
    import importlib.util
    needed = ["fastapi", "uvicorn", "httpx", "sqlalchemy", "alembic", "psycopg", "argon2",
              "cryptography", "pydantic_settings"]
    missing = [m for m in needed if importlib.util.find_spec(m) is None]
    if missing:
        print("ERROR: required Python packages are missing: " + ", ".join(missing))
        print("Run this first (in the project folder), then try again:")
        print("    pip install -e \".[dev]\"")
        print("If you use a virtual environment, activate it first (cmd: .venv\\Scripts\\activate.bat).")
        return False
    return True


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd in ("setup", "serve", "demo", "reset", "audit") and not _check_deps():
        sys.exit(1)
    if cmd in ("setup", "serve", "demo", "reset", "audit", "user") and not _ensure_pg():
        sys.exit(1)
    sys.exit({"setup": setup, "serve": lambda: serve("--lan" in sys.argv), "device-cert": lambda: device_cert_cmd(" ".join(a for a in sys.argv[2:] if not a.startswith("--"))), "reset": reset, "audit": audit, "stop": stop, "user": lambda: user_cmd("--default" in sys.argv),
              "demo": lambda: demo("--lockout" in sys.argv)}.get(cmd, lambda: print(__doc__) or 2)())
