"""Value constraints, an index for the open-alert queue, and the audit log.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-23
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

_CHECKS = {
    ("users", "ck_users_role"): "role IN ('admin', 'analyst', 'viewer')",
    ("alerts", "ck_alerts_status"): (
        "status IN ('new', 'investigating', 'closed_true_positive', 'closed_false_positive')"
    ),
    ("alerts", "ck_alerts_severity"): (
        "severity IN ('informational', 'low', 'medium', 'high', 'critical')"
    ),
    ("alerts", "ck_alerts_detector"): "detector IN ('rule', 'ml')",
    ("alerts", "ck_alerts_count"): "count >= 1",
}


def upgrade() -> None:
    for (table, name), condition in _CHECKS.items():
        op.create_check_constraint(name, table, condition)
    op.create_index(
        "ix_alerts_status_last_seen", "alerts", ["status", sa.text("last_seen DESC")]
    )
    op.create_table(
        "audit_log",
        sa.Column("id", sa.BigInteger, sa.Identity(), primary_key=True),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id")),
        sa.Column("actor_email", sa.String(255)),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("target", sa.String(255)),
        sa.Column("ip", postgresql.INET),
        sa.Column("detail", postgresql.JSONB, nullable=False, server_default="{}"),
    )
    op.create_index("ix_audit_log_ts", "audit_log", [sa.text("ts DESC")])
    op.create_index("ix_audit_log_action_ts", "audit_log", ["action", "ts"])


def downgrade() -> None:
    op.drop_table("audit_log")
    op.drop_index("ix_alerts_status_last_seen", table_name="alerts")
    for (table, name), _ in _CHECKS.items():
        op.drop_constraint(name, table, type_="check")
