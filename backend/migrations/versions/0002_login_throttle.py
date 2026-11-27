"""login_throttle for failed-login lockouts

Revision ID: 0002
Revises: 0001
"""
import os

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "login_throttle",
        sa.Column("key", sa.String(80), primary_key=True),
        sa.Column("failures", sa.Integer, nullable=False, server_default="0"),
        sa.Column("last_failure_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True)),
    )
    role = os.environ.get("APP_DB_ROLE", "sm_app")
    if not role.replace("_", "").isalnum():
        raise RuntimeError("invalid APP_DB_ROLE")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON login_throttle TO {role}")


def downgrade() -> None:
    op.drop_table("login_throttle")
