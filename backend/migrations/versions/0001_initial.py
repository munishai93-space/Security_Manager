"""initial: app_user, session, audit_event with insert-only audit

Revision ID: 0001
Revises:
"""
import os

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def _app_role() -> str:
    role = os.environ.get("APP_DB_ROLE", "sm_app")
    if not role.replace("_", "").isalnum():
        raise RuntimeError("invalid APP_DB_ROLE")
    return role


def upgrade() -> None:
    op.create_table(
        "app_user",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("email", sa.String(320), nullable=False, unique=True),
        sa.Column("password_hash", sa.Text, nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="active"),
        sa.Column("mfa_required", sa.Boolean, nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
    )
    op.create_table(
        "session",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("app_user.id"), nullable=False),
        sa.Column("device_id", postgresql.UUID(as_uuid=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("last_active_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("step_up_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_session_user_id", "session", ["user_id"])
    op.create_table(
        "audit_event",
        sa.Column("id", sa.BigInteger, primary_key=True, autoincrement=True),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True)),
        sa.Column("device_id", postgresql.UUID(as_uuid=True)),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("resource_type", sa.String(64)),
        sa.Column("resource_id", sa.String(128)),
        sa.Column("result", sa.String(16), nullable=False),
        sa.Column("source_ip", sa.String(45)),
        sa.Column("user_agent", sa.String(256)),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("hash", sa.String(64), nullable=False, unique=True),
    )

    # Defence in depth: block UPDATE/DELETE/TRUNCATE on the audit table for everyone.
    op.execute("""
        CREATE FUNCTION audit_event_immutable() RETURNS trigger AS $$
        BEGIN RAISE EXCEPTION 'audit_event is append-only'; END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("""
        CREATE TRIGGER audit_event_no_modify
        BEFORE UPDATE OR DELETE ON audit_event
        FOR EACH ROW EXECUTE FUNCTION audit_event_immutable()
    """)
    op.execute("""
        CREATE TRIGGER audit_event_no_truncate
        BEFORE TRUNCATE ON audit_event
        FOR EACH STATEMENT EXECUTE FUNCTION audit_event_immutable()
    """)

    # Least privilege for the app role.
    role = _app_role()
    op.execute(f"GRANT SELECT, INSERT ON audit_event TO {role}")
    op.execute(f"GRANT USAGE ON SEQUENCE audit_event_id_seq TO {role}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON app_user TO {role}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON session TO {role}")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS audit_event_no_truncate ON audit_event")
    op.execute("DROP TRIGGER IF EXISTS audit_event_no_modify ON audit_event")
    op.drop_table("audit_event")
    op.execute("DROP FUNCTION IF EXISTS audit_event_immutable()")
    op.drop_table("session")
    op.drop_table("app_user")
