from fastapi.testclient import TestClient

from app.main import app


def test_health_ok():
    r = TestClient(app).get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_docs_disabled():
    # Without a device identity the gate answers first; either way nothing is exposed.
    assert TestClient(app).get("/openapi.json").status_code in (403, 404)
