import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.audit.service import AuditError, record_event, verify_chain

FAKE = "FAKE-NOT-A-REAL-SECRET-123"


def test_record_event_and_chain(db):
    a = record_event(db, action="login", result="success", source_ip="203.0.113.5")
    b = record_event(db, action="logout", result="success")
    assert b.prev_hash == a.hash
    assert verify_chain(db)


def test_rejects_invalid_result(db):
    with pytest.raises(AuditError):
        record_event(db, action="login", result="maybe")


@pytest.mark.parametrize("field", ["resource_id", "user_agent", "action"])
def test_rejects_secret_like_values(db, field):
    kwargs = {"action": "x", "result": "success", field: f"password={FAKE}"}
    with pytest.raises(AuditError) as e:
        record_event(db, **kwargs)
    assert FAKE not in str(e.value)


def test_app_role_cannot_update_or_delete_audit(db):
    record_event(db, action="login", result="success")
    db.commit()
    for stmt in ("UPDATE audit_event SET result='x'", "DELETE FROM audit_event",
                 "TRUNCATE audit_event"):
        with pytest.raises(DBAPIError):
            db.execute(text(stmt))
        db.rollback()


def test_owner_also_blocked_by_trigger(admin_db):
    with pytest.raises(DBAPIError):
        admin_db.execute(text("DELETE FROM audit_event"))
    admin_db.rollback()


def test_app_role_cannot_alter_schema(db):
    with pytest.raises(DBAPIError):
        db.execute(text("CREATE TABLE evil (x int)"))
    db.rollback()
    with pytest.raises(DBAPIError):
        db.execute(text("DROP TABLE audit_event"))
    db.rollback()


def test_tamper_detected(admin_db):
    record_event(admin_db, action="a", result="success")
    record_event(admin_db, action="b", result="success")
    admin_db.commit()
    # Simulate a superuser bypassing the trigger.
    admin_db.execute(text("ALTER TABLE audit_event DISABLE TRIGGER audit_event_no_modify"))
    admin_db.execute(text("UPDATE audit_event SET action='forged' WHERE action='a'"))
    assert verify_chain(admin_db) is False
    admin_db.rollback()
