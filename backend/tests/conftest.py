"""DB test fixtures. Requires TEST_DATABASE_URL (app role) and
TEST_MIGRATION_DATABASE_URL (migrator role) pointing at a *_test database."""
import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

APP_URL = os.environ.get("TEST_DATABASE_URL")
MIG_URL = os.environ.get("TEST_MIGRATION_DATABASE_URL")
ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"


@pytest.fixture(scope="session")
def migrated_db():
    if not (APP_URL and MIG_URL):
        pytest.skip("TEST_DATABASE_URL / TEST_MIGRATION_DATABASE_URL not set")
    # Safety: never run destructive migrations against a non-test database.
    assert MIG_URL.rsplit("/", 1)[-1].split("?")[0].endswith("_test")
    os.environ["MIGRATION_DATABASE_URL"] = MIG_URL
    cfg = Config(str(ALEMBIC_INI))
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    yield
    command.downgrade(cfg, "base")


@pytest.fixture()
def db(migrated_db):
    engine = create_engine(APP_URL)
    with Session(engine) as s:
        yield s
        s.rollback()
    engine.dispose()


@pytest.fixture()
def admin_db(migrated_db):
    engine = create_engine(MIG_URL)
    with Session(engine) as s:
        yield s
        s.rollback()
    engine.dispose()


PROXY_SECRET = "test-only-fake-proxy-secret"


@pytest.fixture(autouse=True)
def _env_and_clean(request, monkeypatch):
    """Point the app at the test DB, set the fake proxy secret, empty mutable tables."""
    if not (APP_URL and MIG_URL):
        yield
        return
    from app.api import deps
    monkeypatch.setenv("DATABASE_URL", APP_URL)
    monkeypatch.setenv("PROXY_SHARED_SECRET", PROXY_SECRET)
    deps._factory.cache_clear()
    admin = request.getfixturevalue("admin_db")
    text = __import__("sqlalchemy").text
    admin.execute(text("ALTER TABLE vm_ip_history DISABLE TRIGGER vm_ip_history_append_only"))
    admin.execute(text("ALTER TABLE secret_version DISABLE TRIGGER secret_version_immutable"))
    for t in ("secret_version", "secret", "vm_ip_history", "vm", "session", "login_throttle", "device_enrollment",
              "device", "app_user"):
        admin.execute(text(f"DELETE FROM {t}"))
    admin.execute(text("ALTER TABLE vm_ip_history ENABLE TRIGGER vm_ip_history_append_only"))
    admin.execute(text("ALTER TABLE secret_version ENABLE TRIGGER secret_version_immutable"))
    admin.commit()
    yield
    deps._factory.cache_clear()
