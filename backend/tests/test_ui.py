import hashlib
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.auth.passwords import hash_password
from app.db.models import AppUser, Device
from app.main import app
from tests.conftest import APP_URL, PROXY_SECRET

FRONT = Path(__file__).resolve().parents[2] / "frontend"
PW = "Fake-Passw0rd-For-Tests!"
FP = hashlib.sha256(b"ui-dev").hexdigest()
FP_NEW = hashlib.sha256(b"ui-new").hexdigest()
FP_REV = hashlib.sha256(b"ui-revoked").hexdigest()


def client(fp):
    return TestClient(app, base_url="https://testserver",
                      headers={"x-proxy-auth": PROXY_SECRET, "x-client-cert-fingerprint": fp})


@pytest.fixture()
def world(migrated_db, admin_db):
    engine = create_engine(APP_URL)

    def _db():
        with Session(engine) as s:
            yield s

    app.dependency_overrides[get_db] = _db
    u = AppUser(email="ui@example.com", password_hash=hash_password(PW))
    admin_db.add(u)
    admin_db.flush()
    admin_db.add(Device(name="d", owner_user_id=u.id, status="trusted", cert_fingerprint=FP))
    admin_db.add(Device(name="r", owner_user_id=u.id, status="revoked", cert_fingerprint=FP_REV))
    admin_db.commit()
    yield
    app.dependency_overrides.clear()
    engine.dispose()


def test_ui_served_to_trusted_device_with_strict_csp(world):
    r = client(FP).get("/ui/index.html")
    assert r.status_code == 200 and "Security Manager" in r.text
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "frame-ancestors 'none'" in csp and r.headers["cache-control"] == "no-store"
    assert client(FP).get("/ui/app.js").status_code == 200
    assert client(FP).get("/", follow_redirects=False).headers["location"] == "/ui/"


def test_unregistered_device_only_sees_enrollment_page(world):
    c = client(FP_NEW)
    for ok in ("/ui/enroll.html", "/ui/enroll.js", "/ui/styles.css"):
        assert c.get(ok).status_code == 200
    for denied in ("/ui/index.html", "/ui/app.js", "/vms", "/secrets", "/audit", "/auth/me"):
        assert c.get(denied).status_code == 403, denied


def test_revoked_device_sees_nothing(world):
    c = client(FP_REV)
    for path in ("/ui/enroll.html", "/ui/index.html", "/vms"):
        assert c.get(path).status_code == 403


def test_ui_not_served_without_proxy_secret(world):
    bad = TestClient(app, base_url="https://testserver",
                     headers={"x-proxy-auth": "nope", "x-client-cert-fingerprint": FP})
    assert bad.get("/ui/index.html").status_code == 403


def test_audit_endpoint_requires_login_and_is_read_only(world):
    c = client(FP)
    assert c.get("/audit").status_code == 401
    assert c.post("/auth/login", json={"email": "ui@example.com", "password": PW}).status_code == 200
    r = c.get("/audit", params={"limit": 5, "result": "success"})
    assert r.status_code == 200 and all(e["result"] == "success" for e in r.json()["events"])
    assert c.get("/audit", params={"limit": 500}).status_code == 422
    assert c.get("/audit", params={"action": "x'; drop table"}).status_code == 422
    assert c.post("/audit", json={}).status_code == 405 and c.delete("/audit").status_code == 405


# ---- guardrails on the front-end source (no DB needed) ------------------------------------
JS = {p.name: p.read_text() for p in FRONT.glob("*.js")}
HTML = {p.name: p.read_text() for p in FRONT.glob("*.html")}


@pytest.mark.parametrize("name", sorted(JS))
def test_js_has_no_dangerous_apis(name):
    src = re.sub(r"/\*.*?\*/", "", JS[name], flags=re.S)  # ignore the header comment
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                "new Function", "localStorage", "sessionStorage", "indexedDB", "document.cookie"):
        assert bad not in src, f"{bad} found in {name}"


@pytest.mark.parametrize("name", sorted(HTML))
def test_html_has_no_inline_script_or_style(name):
    html = HTML[name]
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html)       # only external scripts
    assert not re.search(r"\sstyle\s*=", html) and not re.search(r"\son\w+\s*=", html)
    assert "http://" not in html and "https://" not in html            # no third-party resources


def test_dashboard_has_no_recent_activity_and_theme_is_light_sidebar():
    app_js = re.sub(r"/\*.*?\*/", "", JS["app.js"], flags=re.S)
    css = (FRONT / "styles.css").read_text()
    dashboard = app_js[app_js.index("async function viewDashboard"):app_js.index("async function viewVms")]
    assert "Recent activity" not in dashboard and "/audit" not in dashboard  # that lives in the Audit log
    assert "prefers-color-scheme: dark" not in css and "color-scheme: light" in css
    assert ".sidebar" in css and "class: 'sidebar'" in app_js
