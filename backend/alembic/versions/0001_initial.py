"""Initial schema: users, agents, day-partitioned events, alerts, rule state.

Revision ID: 0001
Revises:
Create Date: 2026-12-17
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("email", sa.String(255), nullable=False, unique=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("is_active", sa.Boolean, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "agents",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False, unique=True),
        sa.Column("key_prefix", sa.String(16), nullable=False, unique=True),
        sa.Column("key_hash", sa.String(255), nullable=False),
        sa.Column("is_active", sa.Boolean, nullable=False),
        sa.Column("events_received", sa.BigInteger, nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    # Range-partitioned by day: retention drops whole partitions instead of DELETEing rows.
    op.execute(
        """
        CREATE TABLE events (
            id uuid NOT NULL,
            ts timestamptz NOT NULL,
            received_at timestamptz NOT NULL,
            source varchar(32) NOT NULL,
            host varchar(255),
            category varchar(32) NOT NULL,
            action varchar(64) NOT NULL,
            outcome varchar(16) NOT NULL,
            src_ip inet,
            user_name varchar(255),
            message text NOT NULL,
            fields jsonb NOT NULL DEFAULT '{}'::jsonb,
            agent_id uuid,
            PRIMARY KEY (id, ts)
        ) PARTITION BY RANGE (ts)
        """
    )
    op.execute("CREATE TABLE events_default PARTITION OF events DEFAULT")
    op.create_index("ix_events_ts", "events", ["ts"])
    op.create_index("ix_events_src_ip_ts", "events", ["src_ip", "ts"])
    op.create_index("ix_events_action_ts", "events", ["action", "ts"])
    op.create_index("ix_events_fields", "events", ["fields"], postgresql_using="gin")
    op.execute(
        """
        CREATE FUNCTION ensure_event_partition(day date) RETURNS text AS $$
        DECLARE
            name text := 'events_' || to_char(day, 'YYYYMMDD');
        BEGIN
            IF to_regclass(name) IS NULL THEN
                EXECUTE format(
                    'CREATE TABLE %I PARTITION OF events FOR VALUES FROM (%L) TO (%L)',
                    name, day::timestamp AT TIME ZONE 'UTC', (day + 1)::timestamp AT TIME ZONE 'UTC'
                );
            END IF;
            RETURN name;
        EXCEPTION WHEN check_violation THEN
            -- Rows for that day already sit in the default partition: keep them there.
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql
        """
    )

    op.create_table(
        "alerts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("rule_id", sa.String(128), nullable=False, index=True),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text, nullable=False),
        sa.Column("severity", sa.String(16), nullable=False, index=True),
        sa.Column("status", sa.String(32), nullable=False, index=True),
        sa.Column("detector", sa.String(16), nullable=False),
        sa.Column("entity", sa.String(255), nullable=False, index=True),
        sa.Column("group_key", postgresql.JSONB, nullable=False),
        sa.Column("mitre", postgresql.JSONB, nullable=False),
        sa.Column("explanation", postgresql.JSONB, nullable=False),
        sa.Column("event_ids", postgresql.JSONB, nullable=False),
        sa.Column("count", sa.Integer, nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False, index=True),
        sa.Column("assignee_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_alerts_dedup", "alerts", ["rule_id", "entity", "last_seen"])
    op.create_table(
        "alert_comments",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "alert_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("alerts.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column(
            "author_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False
        ),
        sa.Column("body", sa.Text, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "rule_state",
        sa.Column("rule_id", sa.String(128), primary_key=True),
        sa.Column("enabled", sa.Boolean, nullable=False),
        sa.Column("hits", sa.BigInteger, nullable=False),
        sa.Column("last_hit", sa.DateTime(timezone=True)),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )


def downgrade() -> None:
    op.drop_table("rule_state")
    op.drop_table("alert_comments")
    op.drop_table("alerts")
    op.execute("DROP TABLE events CASCADE")
    op.execute("DROP FUNCTION ensure_event_partition(date)")
    op.drop_table("agents")
    op.drop_table("users")
