import hashlib
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.auth.passwords import hash_password
from app.db.models import AppUser, AuditEvent, Device, Vm, VmIpHistory
from app.main import app
from tests.conftest import APP_URL, PROXY_SECRET

PW = "Fake-Passw0rd-For-Tests!"
FP_A, FP_B = (hashlib.sha256(b"vm-dev-A").hexdigest(), hashlib.sha256(b"vm-dev-B").hexdigest())
FAKE = "FAKE-NOT-A-REAL-SECRET-123"
GOOD = {"name": "web-01", "hostname": "web-01.corp.example", "ip_address": "10.0.0.5",
        "environment": "production", "os": "Ubuntu 24.04", "application": "shop",
        "owner_team": "platform", "notes": "primary web node"}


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


def _client(admin_db, email, fp):
    u = AppUser(email=email, password_hash=hash_password(PW))
    admin_db.add(u)
    admin_db.flush()
    admin_db.add(Device(name="d", owner_user_id=u.id, status="trusted", cert_fingerprint=fp))
    admin_db.commit()
    c = TestClient(app, base_url="https://testserver",
                   headers={"x-proxy-auth": PROXY_SECRET, "x-client-cert-fingerprint": fp})
    assert c.post("/auth/login", json={"email": email, "password": PW}).status_code == 200
    return c, u


@pytest.fixture()
def a(admin_db):
    return _client(admin_db, "a@example.com", FP_A)[0]


@pytest.fixture()
def two(admin_db):
    return _client(admin_db, "a@example.com", FP_A)[0], _client(admin_db, "b@example.com", FP_B)[0]


def mk(c, **over):
    r = c.post("/vms", json={**GOOD, **over})
    assert r.status_code == 201, r.text
    return r.json()


def test_create_read_list_edit_disable_enable_delete(a):
    vm = mk(a)
    assert vm["status"] == "active" and vm["warnings"] == []
    assert a.get(f"/vms/{vm['id']}").json()["hostname"] == GOOD["hostname"]
    assert [v["name"] for v in a.get("/vms").json()] == ["web-01"]
    r = a.patch(f"/vms/{vm['id']}", json={"application": "shop-v2", "environment": "staging"})
    assert r.status_code == 200 and r.json()["application"] == "shop-v2"
    assert a.get("/vms", params={"environment": "production"}).json() == []
    assert a.post(f"/vms/{vm['id']}/disable").json()["status"] == "disabled"
    assert a.get("/vms", params={"status": "active"}).json() == []
    assert a.post(f"/vms/{vm['id']}/enable").json()["status"] == "active"
    assert a.delete(f"/vms/{vm['id']}").status_code == 200
    assert a.get(f"/vms/{vm['id']}").status_code == 404
    assert a.get("/vms").json() == []


def test_ip_change_history_and_audit(a, db):
    vm = mk(a)
    a.patch(f"/vms/{vm['id']}", json={"os": "Debian"})  # no IP change -> no history
    r = a.patch(f"/vms/{vm['id']}", json={"ip_address": "10.0.0.9",
                                          "ip_change_reason": "moved to new subnet"})
    assert r.status_code == 200
    h = a.get(f"/vms/{vm['id']}/ip-history").json()
    assert [(x["previous_ip"], x["new_ip"]) for x in h] == [(None, "10.0.0.5"),
                                                           ("10.0.0.5", "10.0.0.9")]
    assert h[1]["context"] == "moved to new subnet" and h[1]["changed_by"]
    mine = db.execute(select(AuditEvent).where(AuditEvent.resource_id == vm["id"])
                      .order_by(AuditEvent.id)).scalars().all()
    actions = [e.action for e in mine]
    assert actions.count("vm_create") == 1 and actions.count("ip_change") == 1
    assert actions.count("vm_update") == 2
    dump = " ".join(str(vars(e)) for e in db.execute(select(AuditEvent)).scalars())
    assert "10.0.0.9" not in dump  # infrastructure data stays out of the audit log


def test_duplicate_ip_warns_but_allowed(a):
    mk(a)
    assert mk(a, name="web-02")["warnings"] == ["ip_in_use_by_other_vm"]


def test_duplicate_name_conflicts(a):
    mk(a)
    assert a.post("/vms", json=GOOD).status_code == 409
    assert len(a.get("/vms").json()) == 1


def test_idor_other_owner_gets_404_everywhere(two):
    a, b = two
    vm = mk(a)
    vid = vm["id"]
    assert b.get(f"/vms/{vid}").status_code == 404
    assert b.patch(f"/vms/{vid}", json={"os": "x"}).status_code == 404
    assert b.post(f"/vms/{vid}/disable").status_code == 404
    assert b.post(f"/vms/{vid}/enable").status_code == 404
    assert b.delete(f"/vms/{vid}").status_code == 404
    assert b.get(f"/vms/{vid}/ip-history").status_code == 404
    assert b.get("/vms").json() == []
    assert a.get(f"/vms/{vid}").json()["status"] == "active"  # untouched
    assert b.get(f"/vms/{uuid.uuid4()}").status_code == 404  # same answer for unknown IDs


@pytest.mark.parametrize("over", [
    {"ip_address": "999.1.1.1"}, {"ip_address": "0.0.0.0"}, {"ip_address": "224.0.0.1"},
    {"ip_address": "10.0.0.1; rm -rf /"}, {"hostname": "bad host!"}, {"hostname": "-x.example"},
    {"environment": "prod"}, {"name": "x" * 101}, {"name": "web;drop"}, {"notes": "n" * 2001},
    {"os": "line\nbreak"}, {"unknown_field": 1}, {"owner_user_id": str(uuid.uuid4())},
])
def test_invalid_input_rejected(a, over):
    assert a.post("/vms", json={**GOOD, **over}).status_code == 422
    assert a.get("/vms").json() == []


def test_secret_like_notes_rejected_and_not_echoed(a):
    r = a.post("/vms", json={**GOOD, "notes": f"password={FAKE}"})
    assert r.status_code == 422 and FAKE not in r.text
    vm = mk(a)
    r = a.patch(f"/vms/{vm['id']}", json={"notes": f"api_key: {FAKE}"})
    assert r.status_code == 422 and FAKE not in r.text


def test_no_mass_assignment_on_update(a):
    vm = mk(a)
    for field in ({"status": "disabled"}, {"owner_user_id": str(uuid.uuid4())},
                  {"deleted_at": "2020-01-01T00:00:00Z"}, {"id": str(uuid.uuid4())}):
        assert a.patch(f"/vms/{vm['id']}", json=field).status_code == 422
    assert a.get(f"/vms/{vm['id']}").json()["status"] == "active"


def test_sql_injection_text_is_stored_literally(a, db):
    payload = "x'); DROP TABLE vm;--"
    vm = mk(a, notes=payload)
    assert a.get(f"/vms/{vm['id']}").json()["notes"] == payload
    assert db.execute(text("SELECT count(*) FROM vm")).scalar_one() == 1
    assert a.get("/vms", params={"environment": "x' OR '1'='1"}).status_code == 422


def test_pagination_bounds(a):
    assert a.get("/vms", params={"limit": 0}).status_code == 422
    assert a.get("/vms", params={"limit": 201}).status_code == 422
    assert a.get("/vms", params={"offset": -1}).status_code == 422
    for i in range(3):
        mk(a, name=f"n{i}", ip_address=f"10.0.1.{i + 1}")
    assert len(a.get("/vms", params={"limit": 2}).json()) == 2
    assert len(a.get("/vms", params={"limit": 2, "offset": 2}).json()) == 1


def test_soft_delete_keeps_history_and_db_forbids_hard_delete(a, db):
    vm = mk(a)
    a.delete(f"/vms/{vm['id']}")
    assert db.execute(select(Vm).where(Vm.id == uuid.UUID(vm["id"]))).scalar_one().deleted_at
    assert db.execute(select(VmIpHistory)).scalars().all()  # history survives
    for stmt in ("DELETE FROM vm", "DELETE FROM vm_ip_history", "UPDATE vm_ip_history SET new_ip='x'",
                 "TRUNCATE vm_ip_history"):
        with pytest.raises(DBAPIError):
            db.execute(text(stmt))
        db.rollback()
    assert mk(a)["name"] == "web-01"  # deleted name can be reused


def test_history_blocked_even_for_owner_role(admin_db, a):
    mk(a)
    with pytest.raises(DBAPIError):
        admin_db.execute(text("DELETE FROM vm_ip_history"))
    admin_db.rollback()


def test_requires_login_and_trusted_device(a):
    anon = TestClient(app, base_url="https://testserver",
                      headers={"x-proxy-auth": PROXY_SECRET, "x-client-cert-fingerprint": FP_A})
    assert anon.get("/vms").status_code == 401
    assert anon.post("/vms", json=GOOD).status_code == 401
    stranger = TestClient(app, base_url="https://testserver",
                          headers={"x-proxy-auth": PROXY_SECRET,
                                   "x-client-cert-fingerprint": hashlib.sha256(b"nope").hexdigest()})
    assert stranger.get("/vms").status_code == 403
