"""secret (metadata) and secret_version (encrypted values)

Revision ID: 0005
Revises: 0004
"""
import os

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

TYPES = ("password", "database", "api_key", "access_token", "ssh", "private_key",
         "certificate", "service_account", "custom")


def upgrade() -> None:
    op.create_table(
        "secret",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("app_user.id"), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("type", sa.String(24), nullable=False),
        sa.Column("vm_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("vm.id")),
        sa.Column("environment", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="active"),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("rotation_interval_days", sa.Integer),
        sa.Column("current_version", sa.Integer, nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("deleted_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("type IN (" + ",".join(f"'{t}'" for t in TYPES) + ")",
                           name="ck_secret_type"),
        sa.CheckConstraint("environment IN ('development','test','staging','production')",
                           name="ck_secret_environment"),
        sa.CheckConstraint("status IN ('active','revoked')", name="ck_secret_status"),
        sa.CheckConstraint("rotation_interval_days IS NULL OR "
                           "rotation_interval_days BETWEEN 1 AND 3650", name="ck_secret_rotation"),
    )
    op.create_index("ix_secret_owner_user_id", "secret", ["owner_user_id"])
    op.create_index("ix_secret_vm_id", "secret", ["vm_id"])
    op.create_index("uq_secret_owner_name_live", "secret", ["owner_user_id", "name"], unique=True,
                    postgresql_where=sa.text("deleted_at IS NULL"))
    op.create_table(
        "secret_version",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("secret_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("secret.id"),
                  nullable=False),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("ciphertext", sa.LargeBinary, nullable=False),
        sa.Column("nonce", sa.LargeBinary, nullable=False),
        sa.Column("wrapped_dek", sa.LargeBinary, nullable=False),
        sa.Column("key_id", sa.String(64), nullable=False),
        sa.Column("algorithm", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("app_user.id"), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("secret_id", "version", name="uq_secret_version"),
    )
    op.create_index("ix_secret_version_secret_id", "secret_version", ["secret_id"])
    op.execute("""
        CREATE FUNCTION secret_version_guard() RETURNS trigger AS $$
        BEGIN
          IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'secret_version rows cannot be deleted'; END IF;
          IF (NEW.id, NEW.secret_id, NEW.version, NEW.ciphertext, NEW.nonce, NEW.algorithm,
              NEW.created_at, NEW.created_by)
             IS DISTINCT FROM
             (OLD.id, OLD.secret_id, OLD.version, OLD.ciphertext, OLD.nonce, OLD.algorithm,
              OLD.created_at, OLD.created_by)
          THEN RAISE EXCEPTION 'secret_version ciphertext is immutable'; END IF;
          RETURN NEW;
        END; $$ LANGUAGE plpgsql
    """)
    op.execute("""CREATE TRIGGER secret_version_immutable
        BEFORE UPDATE OR DELETE ON secret_version
        FOR EACH ROW EXECUTE FUNCTION secret_version_guard()""")
    op.execute("""CREATE TRIGGER secret_version_no_truncate
        BEFORE TRUNCATE ON secret_version
        FOR EACH STATEMENT EXECUTE FUNCTION append_only_guard()""")

    role = os.environ.get("APP_DB_ROLE", "sm_app")
    if not role.replace("_", "").isalnum():
        raise RuntimeError("invalid APP_DB_ROLE")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON secret TO {role}")  # no DELETE: soft delete only
    op.execute(f"GRANT SELECT, INSERT ON secret_version TO {role}")
    # Only re-wrapping (key rotation) and revocation may change an existing version row.
    op.execute(f"GRANT UPDATE (wrapped_dek, key_id, revoked_at) ON secret_version TO {role}")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS secret_version_no_truncate ON secret_version")
    op.execute("DROP TRIGGER IF EXISTS secret_version_immutable ON secret_version")
    op.drop_table("secret_version")
    op.execute("DROP FUNCTION IF EXISTS secret_version_guard()")
    op.drop_table("secret")
