import base64
import hashlib
import logging
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.api import secrets as secrets_api
from app.api.deps import get_db
from app.audit.service import AuditError, record_event as real_record_event
from app.auth.passwords import hash_password
from app.db.models import AppUser, AuditEvent, Device, UserSession
from app.main import app
from app.vault import service as vault_service
from app.vault.keys import FileKeyProvider
from tests.conftest import APP_URL, PROXY_SECRET

PW = "Fake-Passw0rd-For-Tests!"
VALUE = "FAKE-NOT-A-REAL-SECRET-123"
FP_A, FP_B = hashlib.sha256(b"sec-dev-A").hexdigest(), hashlib.sha256(b"sec-dev-B").hexdigest()
VM = {"name": "web-01", "hostname": "web-01.corp.example", "ip_address": "10.0.0.5",
      "environment": "production"}
BODY = {"name": "db-admin", "type": "database", "environment": "production", "value": VALUE}


@pytest.fixture()
def keyring(tmp_path):
    (tmp_path / "k1.key").write_text(base64.b64encode(os.urandom(32)).decode())  # ephemeral
    (tmp_path / "k1.key").chmod(0o600)
    return tmp_path


@pytest.fixture(autouse=True)
def overrides(migrated_db, keyring):
    engine = create_engine(APP_URL)

    def _db():
        with Session(engine) as s:
            yield s

    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[secrets_api.provider] = lambda: FileKeyProvider(str(keyring), "k1")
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
    return c


@pytest.fixture()
def a(admin_db):
    return _client(admin_db, "a@example.com", FP_A)


@pytest.fixture()
def two(admin_db):
    return _client(admin_db, "a@example.com", FP_A), _client(admin_db, "b@example.com", FP_B)


def mk(c, **over):
    r = c.post("/secrets", json={**BODY, **over})
    assert r.status_code == 201, r.text
    return r.json()


def step_up(c, pw=PW):
    return c.post("/auth/step-up", json={"password": pw})


def reveal(c, sid):
    return c.post(f"/secrets/{sid}/reveal")


# ---- storage and metadata -----------------------------------------------------------------
def test_create_returns_metadata_only_and_value_is_encrypted_at_rest(a, admin_db):
    s = mk(a, rotation_interval_days=90)
    assert "value" not in s and VALUE not in str(s) and s["current_version"] == 1
    assert VALUE not in str(a.get("/secrets").json()) and VALUE not in str(a.get(f"/secrets/{s['id']}").json())
    assert VALUE not in str(a.get(f"/secrets/{s['id']}/versions").json())
    for table in ("secret", "secret_version"):  # raw rows, as the DB owner sees them
        dump = str(admin_db.execute(text(f"SELECT * FROM {table}")).all())
        assert VALUE not in dump
    assert VALUE.encode() not in bytes(admin_db.execute(
        text("SELECT ciphertext FROM secret_version")).scalar_one())


def test_value_never_in_logs_or_audit(a, caplog, db):
    caplog.set_level(logging.DEBUG)
    s = mk(a)
    step_up(a)
    assert reveal(a, s["id"]).json()["value"] == VALUE
    assert VALUE not in caplog.text
    assert VALUE not in " ".join(str(vars(e)) for e in db.execute(select(AuditEvent)).scalars())


def test_metadata_update_and_vm_link(a):
    vm = a.post("/vms", json=VM).json()
    s = mk(a, vm_id=vm["id"])
    assert s["vm_id"] == vm["id"]
    r = a.patch(f"/secrets/{s['id']}", json={"environment": "staging", "vm_id": None})
    assert r.json()["environment"] == "staging" and r.json()["vm_id"] is None
    assert a.patch(f"/secrets/{s['id']}", json={"name": None}).status_code == 422
    assert a.get("/secrets", params={"environment": "production"}).json() == []


def test_vm_with_secrets_cannot_be_deleted(a):
    vm = a.post("/vms", json=VM).json()
    s = mk(a, vm_id=vm["id"])
    assert a.delete(f"/vms/{vm['id']}").status_code == 409
    assert a.delete(f"/secrets/{s['id']}").status_code == 200
    assert a.delete(f"/vms/{vm['id']}").status_code == 200


def test_duplicate_name_conflicts(a):
    mk(a)
    assert a.post("/secrets", json=BODY).status_code == 409
    assert len(a.get("/secrets").json()) == 1


def test_rotation_keeps_history_and_reveals_new_value(a):
    s = mk(a)
    r = a.post(f"/secrets/{s['id']}/rotate", json={"value": "FAKE-ROTATED-456"})
    assert r.status_code == 200 and r.json()["current_version"] == 2
    assert [v["version"] for v in a.get(f"/secrets/{s['id']}/versions").json()] == [1, 2]
    step_up(a)
    assert reveal(a, s["id"]).json() == {"value": "FAKE-ROTATED-456", "version": 2,
                                         "reveal_seconds": 30}


def test_revoke_blocks_reveal_and_rotation_reactivates(a):
    s = mk(a)
    step_up(a)
    assert a.post(f"/secrets/{s['id']}/revoke").json()["status"] == "revoked"
    assert reveal(a, s["id"]).status_code == 409
    assert a.post(f"/secrets/{s['id']}/rotate", json={"value": "FAKE-NEW-789"}).json()["status"] == "active"
    assert reveal(a, s["id"]).json()["value"] == "FAKE-NEW-789"


def test_soft_delete_and_db_permissions(a, db):
    s = mk(a)
    assert a.delete(f"/secrets/{s['id']}").status_code == 200
    assert a.get(f"/secrets/{s['id']}").status_code == 404
    for stmt in ("DELETE FROM secret", "DELETE FROM secret_version", "TRUNCATE secret_version",
                 "UPDATE secret_version SET ciphertext='\\x00'", "UPDATE secret_version SET nonce='\\x00'"):
        with pytest.raises(DBAPIError):
            db.execute(text(stmt))
        db.rollback()


def test_ciphertext_immutable_even_for_schema_owner(a, admin_db):
    mk(a)
    with pytest.raises(DBAPIError):
        admin_db.execute(text("UPDATE secret_version SET ciphertext='\\x00'"))
    admin_db.rollback()
    with pytest.raises(DBAPIError):
        admin_db.execute(text("DELETE FROM secret_version"))
    admin_db.rollback()


# ---- access control ------------------------------------------------------------------------
def test_idor_everything_404_for_other_owner(two):
    a, b = two
    s = mk(a)
    sid = s["id"]
    vm = a.post("/vms", json=VM).json()
    step_up(b)
    for call in (b.get(f"/secrets/{sid}"), b.patch(f"/secrets/{sid}", json={"environment": "test"}),
                 b.post(f"/secrets/{sid}/rotate", json={"value": "FAKE-X-1"}),
                 b.post(f"/secrets/{sid}/revoke"), b.delete(f"/secrets/{sid}"),
                 b.get(f"/secrets/{sid}/versions"), reveal(b, sid)):
        assert call.status_code == 404
    assert b.get("/secrets").json() == []
    assert b.post("/secrets", json={**BODY, "vm_id": vm["id"]}).status_code == 404  # A's VM
    assert a.get(f"/secrets/{sid}").json()["status"] == "active"


def test_requires_login_and_device(a):
    anon = TestClient(app, base_url="https://testserver",
                      headers={"x-proxy-auth": PROXY_SECRET, "x-client-cert-fingerprint": FP_A})
    assert anon.get("/secrets").status_code == 401
    assert anon.post("/secrets", json=BODY).status_code == 401
    assert anon.post(f"/secrets/{uuid.uuid4()}/reveal").status_code == 401
    stranger = TestClient(app, base_url="https://testserver", headers={
        "x-proxy-auth": PROXY_SECRET, "x-client-cert-fingerprint": hashlib.sha256(b"x").hexdigest()})
    assert stranger.get("/secrets").status_code == 403


@pytest.mark.parametrize("over", [
    {"type": "bogus"}, {"environment": "prod"}, {"value": ""}, {"value": "x" * 70000},
    {"name": "bad;name"}, {"rotation_interval_days": 0}, {"unknown": 1},
    {"expires_at": "2030-01-01T00:00:00"}, {"owner_user_id": str(uuid.uuid4())},
])
def test_invalid_input_rejected_without_echoing_value(a, over):
    r = a.post("/secrets", json={**BODY, **over})
    assert r.status_code == 422 and VALUE not in r.text
    assert a.get("/secrets").json() == []


# ---- reveal flow ---------------------------------------------------------------------------
def test_reveal_requires_step_up(a, db):
    s = mk(a)
    r = reveal(a, s["id"])
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required" and VALUE not in r.text
    assert step_up(a, "wrong-password-xx").status_code == 401
    assert reveal(a, s["id"]).status_code == 403
    assert step_up(a).status_code == 200
    r = reveal(a, s["id"])
    assert r.status_code == 200 and r.json()["value"] == VALUE
    assert r.headers["cache-control"] == "no-store"
    events = db.execute(select(AuditEvent).where(AuditEvent.resource_id == s["id"],
                        AuditEvent.action == "secret_reveal").order_by(AuditEvent.id)).scalars().all()
    assert [e.result for e in events] == ["denied", "denied", "attempt", "success"]


def test_step_up_expires(a, admin_db):
    s = mk(a)
    step_up(a)
    admin_db.execute(text("UPDATE session SET step_up_at = now() - interval '6 minutes'"))
    admin_db.commit()
    assert reveal(a, s["id"]).status_code == 403


def test_step_up_bound_to_session_and_device(two, admin_db):
    a, b = two
    s = mk(a)
    step_up(a)
    b.cookies.set("sm_session", a.cookies.get("sm_session"))  # B (trusted) replays A's cookie
    assert reveal(b, s["id"]).status_code == 401


def test_key_unavailable_fails_closed_and_is_audited(a, keyring, db):
    s = mk(a)
    step_up(a)
    (keyring / "k1.key").unlink()
    r = reveal(a, s["id"])
    assert r.status_code == 503 and VALUE not in r.text and "value" not in r.json()
    results = [e.result for e in db.execute(select(AuditEvent).where(
        AuditEvent.resource_id == s["id"], AuditEvent.action == "secret_reveal")
        .order_by(AuditEvent.id)).scalars()]
    assert results == ["attempt", "failure"]


def test_tampered_ciphertext_is_never_returned(a, admin_db):
    s = mk(a)
    step_up(a)
    admin_db.execute(text("ALTER TABLE secret_version DISABLE TRIGGER secret_version_immutable"))
    admin_db.execute(text("UPDATE secret_version SET ciphertext = '\\x00112233445566778899aabbccddeeff00'"))
    admin_db.commit()
    r = reveal(a, s["id"])
    assert r.status_code == 503 and "value" not in r.json()
    admin_db.execute(text("ALTER TABLE secret_version ENABLE TRIGGER secret_version_immutable"))
    admin_db.commit()


def test_reveal_fails_closed_if_final_audit_write_fails(a, monkeypatch):
    s = mk(a)
    step_up(a)

    def flaky(db, **kw):
        if kw.get("result") == "success" and kw.get("action") == "secret_reveal":
            raise AuditError("boom")
        return real_record_event(db, **kw)

    monkeypatch.setattr(secrets_api, "record_event", flaky)
    r = reveal(a, s["id"])
    assert r.status_code == 500 and VALUE not in r.text


def test_reveal_rate_limit(a):
    s = mk(a)
    step_up(a)
    codes = [reveal(a, s["id"]).status_code for _ in range(11)]
    assert codes[:10] == [200] * 10 and codes[10] == 429


def test_expired_flag_and_rotation_due(a):
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    s = mk(a, expires_at=past, rotation_interval_days=30)
    assert s["expired"] is True and s["rotation_due_at"] is not None
