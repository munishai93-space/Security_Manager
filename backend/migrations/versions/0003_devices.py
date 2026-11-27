"""device and device_enrollment

Revision ID: 0003
Revises: 0002
"""
import os

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "device",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("app_user.id"), nullable=False),
        sa.Column("cert_fingerprint", sa.String(64), unique=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("registered_at", sa.DateTime(timezone=True)),
        sa.Column("last_seen_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_reason", sa.String(200)),
        sa.CheckConstraint("status IN ('pending','trusted','revoked')", name="ck_device_status"),
    )
    op.create_index("ix_device_owner_user_id", "device", ["owner_user_id"])
    op.create_table(
        "device_enrollment",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("device_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("device.id"), nullable=False),
        sa.Column("code_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_device_enrollment_device_id", "device_enrollment", ["device_id"])
    role = os.environ.get("APP_DB_ROLE", "sm_app")
    if not role.replace("_", "").isalnum():
        raise RuntimeError("invalid APP_DB_ROLE")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON device TO {role}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON device_enrollment TO {role}")


def downgrade() -> None:
    op.drop_table("device_enrollment")
    op.drop_table("device")
