"""mcp events: what the Mac agent's local MCP proxy saw (wave 2, track 3)

- mcp_events: one row per proxy event (server, MCP tool, direction, action, secret rule ids
  and counts; never argument or result text). The id comes from the agent; the primary key
  (organization_id, id) makes a resent event a no-op. Forced RLS like every tenant table; the
  app role may only read and insert (events are a record, never changed).
- accessors.attributes (from 0005) gets a "wrapped" flag for MCP servers; no schema change.

Revision ID: 0007
Revises: 0006
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def _security_sql() -> list[str]:
    t = "mcp_events"
    return [
        f"GRANT SELECT, INSERT ON {t} TO datashield_app",
        f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY",
        f"CREATE POLICY {t}_select ON {t} FOR SELECT USING (organization_id = app_current_org())",
        f"CREATE POLICY {t}_insert ON {t} FOR INSERT WITH CHECK (organization_id = app_current_org())",
    ]


def upgrade() -> None:
    op.create_table(
        "mcp_events",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column(
            "organization_id",
            sa.UUID(),
            sa.ForeignKey("organizations.id", name="fk_mcp_events_organization_id_organizations"),
            nullable=False,
        ),
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("accessor_id", sa.UUID(), nullable=True),
        sa.Column("tool_id", sa.String(length=64), nullable=False),
        sa.Column("server_name", sa.String(length=100), nullable=False),
        sa.Column("direction", sa.String(length=12), nullable=False),
        sa.Column("method", sa.String(length=64), nullable=False),
        sa.Column("tool_name", sa.String(length=128), nullable=False),
        sa.Column("action", sa.String(length=12), nullable=False),
        sa.Column(
            "rules",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("organization_id", "id", name="pk_mcp_events"),
        sa.ForeignKeyConstraint(
            ["organization_id", "device_id"],
            ["devices.organization_id", "devices.id"],
            name="fk_mcp_events_device",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "accessor_id"],
            ["accessors.organization_id", "accessors.id"],
            name="fk_mcp_events_accessor",
        ),
        sa.CheckConstraint(
            "direction IN ('to_server','from_server')", name=op.f("ck_mcp_events_direction_valid")
        ),
        sa.CheckConstraint(
            "action IN ('logged','redacted','blocked','too_large')",
            name=op.f("ck_mcp_events_action_valid"),
        ),
    )
    op.create_index(
        "ix_mcp_events_org_device_at", "mcp_events", ["organization_id", "device_id", "at"]
    )
    op.create_index(
        "ix_mcp_events_org_accessor_at", "mcp_events", ["organization_id", "accessor_id", "at"]
    )

    for stmt in _security_sql():
        op.execute(sa.text(stmt))


def downgrade() -> None:
    # Policies and grants disappear with the table. Accessor "wrapped" flags are plain jsonb
    # keys; drop them so a later upgrade starts clean.
    op.drop_table("mcp_events")
    op.execute(
        sa.text(
            "UPDATE accessors SET attributes = NULLIF(attributes - 'wrapped', '{}'::jsonb) "
            "WHERE accessor_type = 'mcp_server' AND attributes IS NOT NULL"
        )
    )
