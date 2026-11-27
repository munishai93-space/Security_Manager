"""vm and vm_ip_history (append-only history)

Revision ID: 0004
Revises: 0003
"""
import os

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "vm",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("app_user.id"), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("hostname", sa.String(253), nullable=False),
        sa.Column("ip_address", sa.String(45), nullable=False),
        sa.Column("environment", sa.String(16), nullable=False),
        sa.Column("os", sa.String(100)),
        sa.Column("application", sa.String(100)),
        sa.Column("owner_team", sa.String(100)),
        sa.Column("status", sa.String(16), nullable=False, server_default="active"),
        sa.Column("notes", sa.Text),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("deleted_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("environment IN ('development','test','staging','production')",
                           name="ck_vm_environment"),
        sa.CheckConstraint("status IN ('active','disabled')", name="ck_vm_status"),
        sa.CheckConstraint("char_length(notes) <= 2000", name="ck_vm_notes_len"),
    )
    op.create_index("ix_vm_owner_user_id", "vm", ["owner_user_id"])
    op.create_index("uq_vm_owner_name_live", "vm", ["owner_user_id", "name"], unique=True,
                    postgresql_where=sa.text("deleted_at IS NULL"))
    op.create_table(
        "vm_ip_history",
        sa.Column("id", sa.BigInteger, primary_key=True, autoincrement=True),
        sa.Column("vm_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("vm.id"), nullable=False),
        sa.Column("previous_ip", sa.String(45)),
        sa.Column("new_ip", sa.String(45), nullable=False),
        sa.Column("changed_by", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("app_user.id"), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("context", sa.String(200), nullable=False),
    )
    op.create_index("ix_vm_ip_history_vm_id", "vm_ip_history", ["vm_id"])
    op.execute("""
        CREATE FUNCTION append_only_guard() RETURNS trigger AS $$
        BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("""CREATE TRIGGER vm_ip_history_append_only
        BEFORE UPDATE OR DELETE ON vm_ip_history
        FOR EACH ROW EXECUTE FUNCTION append_only_guard()""")
    op.execute("""CREATE TRIGGER vm_ip_history_no_truncate
        BEFORE TRUNCATE ON vm_ip_history
        FOR EACH STATEMENT EXECUTE FUNCTION append_only_guard()""")

    role = os.environ.get("APP_DB_ROLE", "sm_app")
    if not role.replace("_", "").isalnum():
        raise RuntimeError("invalid APP_DB_ROLE")
    # No DELETE on vm: deletion is a soft delete. History is insert/select only.
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON vm TO {role}")
    op.execute(f"GRANT SELECT, INSERT ON vm_ip_history TO {role}")
    op.execute(f"GRANT USAGE ON SEQUENCE vm_ip_history_id_seq TO {role}")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS vm_ip_history_no_truncate ON vm_ip_history")
    op.execute("DROP TRIGGER IF EXISTS vm_ip_history_append_only ON vm_ip_history")
    op.drop_table("vm_ip_history")
    op.execute("DROP FUNCTION IF EXISTS append_only_guard()")
    op.drop_table("vm")
