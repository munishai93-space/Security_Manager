import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from app.api.deps import COOKIE_NAME, get_db
from app.audit.service import verify_chain
from app.auth.passwords import hash_password, verify_password
from app.auth.sessions import (IDLE_TIMEOUT, create_session, revoke_session,
                               validate_session)
from app.db.models import AppUser, AuditEvent, Device, UserSession
from app.main import app
from tests.conftest import APP_URL, PROXY_SECRET

PW = "Fake-Passw0rd-For-Tests!"  # fake, test only
EMAIL = "tester@example.com"


FP = hashlib.sha256(b"fake-device-A").hexdigest()


@pytest.fixture()
def user(admin_db):
    u = AppUser(email=EMAIL, password_hash=hash_password(PW))
    admin_db.add(u)
    admin_db.flush()
    admin_db.add(Device(name="test laptop", owner_user_id=u.id, status="trusted",
                        cert_fingerprint=FP))
    admin_db.commit()
    return u


@pytest.fixture()
def client(migrated_db):
    engine = create_engine(APP_URL)

    def _db():
        with Session(engine) as s:
            yield s

    app.dependency_overrides[get_db] = _db
    yield TestClient(app, base_url="https://testserver",
                     headers={"x-proxy-auth": PROXY_SECRET, "x-client-cert-fingerprint": FP})
    app.dependency_overrides.clear()
    engine.dispose()


def login(client, pw=PW, email=EMAIL):
    return client.post("/auth/login", json={"email": email, "password": pw})


def test_password_hash_is_argon2id_and_verifies():
    h = hash_password(PW)
    assert h.startswith("$argon2id$") and PW not in h
    assert verify_password(h, PW) and not verify_password(h, "wrong")
    assert not verify_password(None, PW)


def test_login_success_sets_secure_cookie_and_me_works(client, user):
    r = login(client)
    assert r.status_code == 200
    c = r.headers["set-cookie"].lower()
    assert "httponly" in c and "secure" in c and "samesite=strict" in c
    assert client.get("/auth/me").json() == {"email": EMAIL}


def test_wrong_password_and_unknown_user_look_identical(client, user):
    a = login(client, pw="wrong-password-123")
    b = login(client, email="nobody@example.com")
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_me_requires_session(client, user):
    assert client.get("/auth/me").status_code == 401
    client.cookies.set(COOKIE_NAME, "forged-token")
    assert client.get("/auth/me").status_code == 401


def test_logout_revokes_session(client, user):
    login(client)
    token = client.cookies.get(COOKIE_NAME)
    assert client.post("/auth/logout").status_code == 200
    client.cookies.set(COOKIE_NAME, token)  # replay old token
    assert client.get("/auth/me").status_code == 401


def test_lockout_after_repeated_failures(client, user):
    for _ in range(5):
        assert login(client, pw="bad-password-xx").status_code == 401
    r = login(client)  # correct password, but locked
    assert r.status_code == 429 and "retry-after" in r.headers


def test_session_idle_and_absolute_expiry_and_revoke(db, user):
    now = datetime.now(timezone.utc)
    tok = create_session(db, user.id, now=now)
    assert validate_session(db, tok, now=now + IDLE_TIMEOUT - timedelta(seconds=1))
    assert validate_session(db, tok, now=now + timedelta(hours=1) + IDLE_TIMEOUT) is None  # idle
    tok2 = create_session(db, user.id, now=now)
    assert validate_session(db, tok2, now=now + timedelta(hours=9)) is None  # absolute
    tok3 = create_session(db, user.id, now=now)
    revoke_session(db, tok3)
    assert validate_session(db, tok3, now=now) is None
    db.rollback()


def test_raw_token_not_stored(db, user):
    tok = create_session(db, user.id)
    ids = [s.id for s in db.execute(select(UserSession)).scalars()]
    assert tok not in ids and all(len(i) == 64 for i in ids)
    db.rollback()


def test_cross_origin_post_blocked(client, user):
    r = client.post("/auth/login", json={"email": EMAIL, "password": PW},
                    headers={"origin": "https://evil.example"})
    assert r.status_code == 403


def test_invalid_input_rejected(client, user):
    assert client.post("/auth/login", json={"email": "a@b.co", "password": "x" * 5000}).status_code == 422
    assert client.post("/auth/login", json={"email": "a@b.co"}).status_code == 422


def test_security_headers(client):
    h = client.get("/health").headers
    assert h["cache-control"] == "no-store" and h["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in h["content-security-policy"]


def test_audit_records_auth_events_without_secrets(client, user, db):
    login(client, pw="bad-password-xx")
    login(client)
    client.post("/auth/logout")
    rows = db.execute(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(3)).scalars().all()
    assert {(r.action, r.result) for r in rows} == {
        ("login", "failure"), ("login", "success"), ("logout", "success")}
    dump = " ".join(str(vars(r)) for r in rows)
    assert PW not in dump and "bad-password-xx" not in dump
    assert verify_chain(db)


# ---- login ID: email OR domain ID --------------------------------------------------------
@pytest.mark.parametrize("stored,typed", [
    ("corp\\munish", "CORP\\Munish"),            # DOMAIN\\user, case-insensitive
    ("munish@corp.example", "Munish@Corp.Example"),  # email style
    ("munish.k", "  munish.k  "),                    # plain id, surrounding spaces ignored
])
def test_login_with_email_or_domain_id(client, user, admin_db, stored, typed):
    admin_db.add(AppUser(email=stored, password_hash=hash_password(PW)))
    admin_db.commit()
    assert login(client, email=typed).status_code == 200
    assert client.get("/auth/me").json() == {"email": stored}


@pytest.mark.parametrize("bad", ["ab", "has space", "tab\there", "new\nline", "x" * 321, ""])
def test_malformed_login_ids_rejected(client, user, bad):
    r = client.post("/auth/login", json={"email": bad, "password": PW})
    assert r.status_code == 422 and PW not in r.text
