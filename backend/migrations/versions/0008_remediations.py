"""remediations: fix-it workflows (wave 3, F1)

- findings gets the tenant-scoped key uq_findings_org_id (organization_id, id), so a
  remediation can point at its finding only within its own organization.
- remediations: one per finding (uq_remediations_org_finding); state 'open' | 'in_progress' |
  'fixed_pending_verify' | 'verified' | 'dismissed', an optional assignee, a plain-text note of
  at most 2,000 characters, a dismiss reason ('accepted_risk' | 'false_positive' | 'other')
  exactly when dismissed, who created it and when it was created, changed and verified.
- remediation_events: the append-only timeline (who, when, from and to state, note, assignee
  changes); actor_user_id NULL means a scan verified or reopened it.
Forced RLS like every tenant table. The app role may read, insert and update remediations, and
only read and insert remediation_events; nothing is ever deleted.

Revision ID: 0008
Revises: 0007
"""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

STATES = "('open','in_progress','fixed_pending_verify','verified','dismissed')"


def _org(table: str) -> sa.Column:
    return sa.Column(
        "organization_id",
        sa.UUID(),
        sa.ForeignKey("organizations.id", name=f"fk_{table}_organization_id_organizations"),
        nullable=False,
    )


def _user(table: str, column: str, nullable: bool) -> sa.Column:
    return sa.Column(
        column,
        sa.UUID(),
        sa.ForeignKey("users.id", name=f"fk_{table}_{column}_users"),
        nullable=nullable,
    )


def _ts(name: str, default: bool = True, nullable: bool = False) -> sa.Column:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        server_default=sa.text("now()") if default else None,
        nullable=nullable,
    )


def _security_sql() -> list[str]:
    stmts: list[str] = []
    for t, grant in (
        ("remediations", "SELECT, INSERT, UPDATE"),
        ("remediation_events", "SELECT, INSERT"),
    ):
        stmts += [
            f"GRANT {grant} ON {t} TO datashield_app",
            f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY {t}_select ON {t} FOR SELECT USING (organization_id = app_current_org())",
            f"CREATE POLICY {t}_insert ON {t} FOR INSERT WITH CHECK (organization_id = app_current_org())",
        ]
    stmts.append(
        """CREATE POLICY remediations_update ON remediations FOR UPDATE
           USING (organization_id = app_current_org())
           WITH CHECK (organization_id = app_current_org())"""
    )
    return stmts


def upgrade() -> None:
    op.create_unique_constraint("uq_findings_org_id", "findings", ["organization_id", "id"])

    op.create_table(
        "remediations",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        _org("remediations"),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("state", sa.String(length=30), server_default=sa.text("'open'"), nullable=False),
        _user("remediations", "assignee_user_id", nullable=True),
        sa.Column("note", sa.String(length=2000), nullable=True),
        sa.Column("dismissed_reason", sa.String(length=30), nullable=True),
        _user("remediations", "created_by", nullable=False),
        _ts("created_at"),
        _ts("updated_at"),
        _ts("verified_at", default=False, nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_remediations")),
        sa.UniqueConstraint("organization_id", "id", name="uq_remediations_org_id"),
        sa.UniqueConstraint("organization_id", "finding_id", name="uq_remediations_org_finding"),
        sa.ForeignKeyConstraint(
            ["organization_id", "finding_id"],
            ["findings.organization_id", "findings.id"],
            name="fk_remediations_finding",
        ),
        sa.CheckConstraint(f"state IN {STATES}", name=op.f("ck_remediations_state_valid")),
        sa.CheckConstraint(
            "dismissed_reason IS NULL OR "
            "dismissed_reason IN ('accepted_risk','false_positive','other')",
            name=op.f("ck_remediations_dismissed_reason_valid"),
        ),
        sa.CheckConstraint(
            "(state = 'dismissed') = (dismissed_reason IS NOT NULL)",
            name=op.f("ck_remediations_dismissed_reason_with_state"),
        ),
    )
    op.create_index("ix_remediations_org_state", "remediations", ["organization_id", "state"])
    op.create_index(
        "ix_remediations_org_assignee", "remediations", ["organization_id", "assignee_user_id"]
    )

    op.create_table(
        "remediation_events",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        _org("remediation_events"),
        sa.Column("remediation_id", sa.UUID(), nullable=False),
        _user("remediation_events", "actor_user_id", nullable=True),
        _ts("occurred_at"),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("from_state", sa.String(length=30), nullable=True),
        sa.Column("to_state", sa.String(length=30), nullable=False),
        sa.Column("note", sa.String(length=2000), nullable=True),
        sa.Column(
            "assignee_changed", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        _user("remediation_events", "assignee_user_id", nullable=True),
        sa.Column("dismissed_reason", sa.String(length=30), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_remediation_events")),
        sa.ForeignKeyConstraint(
            ["organization_id", "remediation_id"],
            ["remediations.organization_id", "remediations.id"],
            name="fk_remediation_events_remediation",
        ),
        sa.CheckConstraint(
            "kind IN ('created','updated','verified','reopened')",
            name=op.f("ck_remediation_events_kind_valid"),
        ),
        sa.CheckConstraint(
            f"to_state IN {STATES}", name=op.f("ck_remediation_events_to_state_valid")
        ),
    )
    op.create_index(
        "ix_remediation_events_org_remediation_time",
        "remediation_events",
        ["organization_id", "remediation_id", "occurred_at"],
    )

    for stmt in _security_sql():
        op.execute(sa.text(stmt))


def downgrade() -> None:
    # Policies and grants disappear with their tables.
    op.drop_table("remediation_events")
    op.drop_table("remediations")
    op.drop_constraint("uq_findings_org_id", "findings", type_="unique")
