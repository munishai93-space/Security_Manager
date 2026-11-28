import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.auth.passwords import hash_password
from app.db.models import AppUser, AuditEvent, Device, DeviceEnrollment
from app.devices import service
from app.main import app
from tests.conftest import APP_URL, PROXY_SECRET

PW = "Fake-Passw0rd-For-Tests!"
EMAIL = "tester@example.com"


def fp(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


FP_A, FP_B, FP_NEW = fp("fake-device-A"), fp("fake-device-B"), fp("fake-device-new")


def make_client(fingerprint=None, secret=PROXY_SECRET):
    headers = {}
    if secret is not None:
        headers["x-proxy-auth"] = secret
    if fingerprint is not None:
        headers["x-client-cert-fingerprint"] = fingerprint
    return TestClient(app, base_url="https://testserver", headers=headers)


@pytest.fixture(autouse=True)
def override_db(migrated_db):
    engine = create_engine(APP_URL)

    def _db():
        with Session(engine) as s:
            yield s

    app.dependency_overrides[get_db] = _db
    yield
    app.dependency_overrides.clear()
    engine.dispose()


@pytest.fixture()
def world(admin_db):
    """One user, trusted device A, trusted device B, revoked device R."""
    u = AppUser(email=EMAIL, password_hash=hash_password(PW))
    admin_db.add(u)
    admin_db.flush()
    devs = {}
    for key, f, status in (("A", FP_A, "trusted"), ("B", FP_B, "trusted"),
                           ("R", fp("fake-revoked"), "revoked")):
        d = Device(name=f"dev {key}", owner_user_id=u.id, status=status, cert_fingerprint=f)
        admin_db.add(d)
        devs[key] = d
    admin_db.commit()
    return u, devs


def login(c):
    return c.post("/auth/login", json={"email": EMAIL, "password": PW})


# ---- device gate -----------------------------------------------------------------

def test_health_is_open_but_everything_else_needs_a_device(world):
    assert make_client(None, None).get("/health").status_code == 200
    r = make_client(None, None).get("/auth/me")
    assert r.status_code == 403 and r.json() == {"detail": "ACCESS DENIED"}


def test_unknown_device_denied(world):
    assert make_client(FP_NEW).get("/auth/me").status_code == 403
    assert make_client(FP_NEW).post("/auth/login",
                                    json={"email": EMAIL, "password": PW}).status_code == 403


def test_revoked_device_denied(world):
    assert make_client(fp("fake-revoked")).post(
        "/auth/login", json={"email": EMAIL, "password": PW}).status_code == 403


def test_missing_or_wrong_proxy_secret_denied(world):
    assert make_client(FP_A, None).get("/auth/me").status_code == 403
    assert make_client(FP_A, "wrong-secret").get("/auth/me").status_code == 403


@pytest.mark.parametrize("bad", ["", "xyz", "A" * 10, "g" * 64, "' OR 1=1 --"])
def test_malformed_fingerprint_denied(world, bad):
    assert make_client(bad).get("/auth/me").status_code == 403


def test_trusted_device_works_and_ip_change_is_irrelevant(world):
    c = make_client(FP_A)
    assert login(c).status_code == 200
    assert c.get("/auth/me").status_code == 200  # no IP-based logic involved


def test_gate_fails_closed_without_configured_secret(world, monkeypatch):
    monkeypatch.setenv("PROXY_SHARED_SECRET", "")
    assert make_client(FP_A, "").get("/auth/me").status_code == 403


# ---- session binding ---------------------------------------------------------------

def test_session_cookie_is_bound_to_its_device(world):
    a = make_client(FP_A)
    login(a)
    stolen = a.cookies.get("sm_session")
    b = make_client(FP_B)
    b.cookies.set("sm_session", stolen)
    assert b.get("/auth/me").status_code == 401  # B is trusted, but not A's session


# ---- enrollment --------------------------------------------------------------------

def _pending(admin_db, user, name="new laptop", now=None):
    dev, code = service.create_pending_device(admin_db, user.id, name, now)
    admin_db.commit()
    return dev, code


def test_enrollment_makes_device_trusted(world, admin_db):
    u, _ = world
    dev, code = _pending(admin_db, u)
    c = make_client(FP_NEW)
    assert c.get("/auth/me").status_code == 403  # not yet trusted
    r = c.post("/devices/enroll", json={"code": code})
    assert r.status_code == 200 and r.json()["status"] == "trusted"
    assert login(c).status_code == 200
    assert c.post("/devices/enroll", json={"code": code}).status_code == 403  # now registered


def test_code_is_single_use_and_stored_hashed(world, admin_db):
    u, _ = world
    dev, code = _pending(admin_db, u)
    assert make_client(FP_NEW).post("/devices/enroll", json={"code": code}).status_code == 200
    other = make_client(fp("another-device"))
    assert other.post("/devices/enroll", json={"code": code}).status_code == 400
    stored = [e.code_hash for e in admin_db.execute(select(DeviceEnrollment)).scalars()]
    assert code not in stored


def test_expired_and_wrong_codes_rejected(world, admin_db):
    u, _ = world
    old = datetime.now(timezone.utc) - timedelta(hours=1)
    _, expired = _pending(admin_db, u, now=old)
    c = make_client(FP_NEW)
    assert c.post("/devices/enroll", json={"code": expired}).status_code == 400
    assert c.post("/devices/enroll", json={"code": "x" * 22}).status_code == 400


def test_enrollment_brute_force_is_locked_out(world, admin_db):
    u, _ = world
    _, code = _pending(admin_db, u)
    c = make_client(FP_NEW)
    for _ in range(5):
        assert c.post("/devices/enroll", json={"code": "w" * 22}).status_code == 400
    assert c.post("/devices/enroll", json={"code": code}).status_code == 429


def test_revoked_fingerprint_cannot_re_enroll(world, admin_db):
    u, _ = world
    _, code = _pending(admin_db, u)
    r = make_client(fp("fake-revoked")).post("/devices/enroll", json={"code": code})
    assert r.status_code == 403


# ---- revocation and IDOR -------------------------------------------------------------

def test_revoke_blocks_device_and_kills_its_sessions(world):
    _, devs = world
    a, b = make_client(FP_A), make_client(FP_B)
    login(a)
    login(b)
    assert b.post(f"/devices/{devs['A'].id}/revoke", json={}).status_code == 200
    assert a.get("/auth/me").status_code == 403  # device now untrusted
    assert b.get("/auth/me").status_code == 200  # other device unaffected
    st = {d["name"]: d["status"] for d in b.get("/devices").json()}
    assert st["dev A"] == "revoked"


def test_cannot_revoke_someone_elses_device(world, admin_db):
    other = AppUser(email="other@example.com", password_hash=hash_password(PW))
    admin_db.add(other)
    admin_db.flush()
    foreign = Device(name="foreign", owner_user_id=other.id, status="trusted",
                     cert_fingerprint=fp("foreign"))
    admin_db.add(foreign)
    admin_db.commit()
    a = make_client(FP_A)
    login(a)
    assert a.post(f"/devices/{foreign.id}/revoke", json={}).status_code == 404
    assert a.post(f"/devices/{uuid.uuid4()}/revoke", json={}).status_code == 404
    assert all(d["name"] != "foreign" for d in a.get("/devices").json())
    admin_db.refresh(foreign)
    assert foreign.status == "trusted"


# ---- audit ------------------------------------------------------------------------------

def test_denials_and_enrollment_are_audited_without_secrets(world, admin_db, db):
    u, _ = world
    make_client(FP_NEW).get("/auth/me")
    _, code = _pending(admin_db, u)
    make_client(FP_NEW).post("/devices/enroll", json={"code": code})
    rows = db.execute(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(2)).scalars().all()
    assert {(r.action, r.result) for r in rows} == {
        ("device_access", "denied"), ("device_enroll", "success")}
    dump = " ".join(str(vars(r)) for r in rows)
    assert code not in dump and PROXY_SECRET not in dump


# ---- client IP comes from the authenticated proxy, not the socket ---------------------------
def test_forwarded_ip_used_for_audit_and_throttle(world, db):
    c = make_client(FP_A)
    c.headers["x-forwarded-for"] = "203.0.113.7, 10.0.0.1"
    c.post("/auth/login", json={"email": EMAIL, "password": "wrong-password-xx"})
    row = db.execute(select(AuditEvent).where(AuditEvent.action == "login")
                     .order_by(AuditEvent.id.desc()).limit(1)).scalar_one()
    assert row.source_ip == "203.0.113.7"
    from app.db.models import LoginThrottle
    keys = {t.key for t in db.execute(select(LoginThrottle)).scalars()}
    assert "ip:203.0.113.7" in keys and "ip:testclient" not in keys


@pytest.mark.parametrize("bad", ["not-an-ip", "999.1.1.1", "' OR 1=1", ""])
def test_malformed_forwarded_header_ignored(world, db, bad):
    c = make_client(FP_A)
    c.headers["x-forwarded-for"] = bad
    c.post("/auth/login", json={"email": EMAIL, "password": "wrong-password-xx"})
    row = db.execute(select(AuditEvent).where(AuditEvent.action == "login")
                     .order_by(AuditEvent.id.desc()).limit(1)).scalar_one()
    assert row.source_ip == "testclient"  # fell back to the socket peer


def test_forwarded_header_ignored_without_proxy_secret(world, db):
    c = make_client(FP_A, secret="wrong")
    c.headers["x-forwarded-for"] = "203.0.113.7"
    assert c.get("/auth/me").status_code == 403
    row = db.execute(select(AuditEvent).where(AuditEvent.action == "device_access")
                     .order_by(AuditEvent.id.desc()).limit(1)).scalar_one()
    assert row.source_ip == "testclient"  # spoofed header not trusted


def test_db_failure_fails_closed_and_logs_reason_without_leaking(world, monkeypatch, caplog):
    import app.main as main

    def boom():
        raise RuntimeError("db password=FAKE-NOT-A-REAL-SECRET-123 unreachable")

    monkeypatch.setattr(main, "_factory", boom)
    r = make_client(FP_A).get("/auth/me")
    assert r.status_code == 403 and r.json() == {"detail": "ACCESS DENIED"}
    assert "FAKE-NOT-A-REAL-SECRET-123" not in r.text           # nothing leaks to the client
    assert "device check failed (RuntimeError)" in caplog.text    # reason is logged...
    assert "FAKE-NOT-A-REAL-SECRET-123" not in caplog.text        # ...without the details


def test_denied_message_is_generic_unless_trial_hint_enabled(world, monkeypatch):
    monkeypatch.delenv("TRIAL_HINT", raising=False)
    assert make_client(FP_NEW).get("/auth/me").json() == {"detail": "ACCESS DENIED"}
    monkeypatch.setenv("TRIAL_HINT", "1")  # only the local trial helper sets this
    body = make_client(FP_NEW).get("/auth/me").json()
    assert body["detail"] == "ACCESS DENIED" and "8080" in body["hint"]


# ---- adding devices from the UI/API (password re-check, one-time code) ---------------------
FP_NEW2 = fp("fake-device-added-via-ui")


def _step_up(c, pw=PW):
    return c.post("/auth/step-up", json={"password": pw})


def test_add_device_requires_password_recheck(world, db):
    a = make_client(FP_A)
    login(a)
    r = a.post("/devices", json={"name": "Second laptop"})
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required"
    assert _step_up(a, "wrong-password-xx").status_code == 401
    assert a.post("/devices", json={"name": "Second laptop"}).status_code == 403
    assert _step_up(a).status_code == 200
    r = a.post("/devices", json={"name": "Second laptop"})
    assert r.status_code == 201 and r.json()["status"] == "pending"
    assert len(r.json()["enrollment_code"]) >= 16 and r.json()["expires_in_seconds"] == 900
    results = [e.result for e in db.execute(select(AuditEvent).where(
        AuditEvent.action == "device_create").order_by(AuditEvent.id)).scalars()]
    assert results[-3:] == ["denied", "denied", "success"]


def test_added_device_can_enroll_and_sign_in_and_multiple_devices_work(world):
    a = make_client(FP_A)
    login(a)
    _step_up(a)
    codes = {}
    for name, f in (("Laptop two", FP_NEW), ("Laptop three", FP_NEW2)):
        codes[f] = a.post("/devices", json={"name": name}).json()["enrollment_code"]
    for f, code in codes.items():
        c = make_client(f)
        assert c.get("/auth/me").status_code == 403            # not trusted yet
        assert c.post("/devices/enroll", json={"code": code}).status_code == 200
        assert login(c).status_code == 200                      # now trusted: can sign in
        assert c.get("/auth/me").status_code == 200
    names = {d["name"]: d["status"] for d in a.get("/devices").json()}
    assert names["Laptop two"] == names["Laptop three"] == "trusted"
    assert a.get("/auth/me").status_code == 200                 # original device unaffected


def test_add_device_validation_cap_and_auth(world, admin_db):
    anon = make_client(FP_A)
    assert anon.post("/devices", json={"name": "x"}).status_code == 401
    assert make_client(FP_NEW).post("/devices", json={"name": "x"}).status_code == 403
    a = make_client(FP_A)
    login(a)
    _step_up(a)
    for bad in ({"name": ""}, {"name": "bad;name"}, {"name": "x" * 101}, {"name": "ok", "owner": 1},
                {"name": "../etc"}, {}):
        assert a.post("/devices", json=bad).status_code == 422, bad
    for i in range(10):
        assert a.post("/devices", json={"name": f"pending {i}"}).status_code == 201
    assert a.post("/devices", json={"name": "one too many"}).status_code == 409


def test_pending_device_can_be_cancelled_and_code_stops_working(world):
    a = make_client(FP_A)
    login(a)
    _step_up(a)
    r = a.post("/devices", json={"name": "to cancel"}).json()
    assert a.post(f"/devices/{r['id']}/revoke", json={"reason": "cancelled"}).status_code == 200
    assert make_client(FP_NEW).post("/devices/enroll",
                                    json={"code": r["enrollment_code"]}).status_code == 400


def test_enrollment_code_not_stored_or_audited(world, admin_db, db):
    a = make_client(FP_A)
    login(a)
    _step_up(a)
    code = a.post("/devices", json={"name": "secretless"}).json()["enrollment_code"]
    from app.db.models import DeviceEnrollment
    assert code not in [e.code_hash for e in admin_db.execute(select(DeviceEnrollment)).scalars()]
    assert code not in " ".join(str(vars(e)) for e in db.execute(select(AuditEvent)).scalars())
