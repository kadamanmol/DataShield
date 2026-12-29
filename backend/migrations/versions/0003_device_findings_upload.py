"""device findings upload: upload batches, token replay protection, edge resolution

Revision ID: 0003
Revises: 0002
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def _security_sql() -> list[str]:
    t, u = "device_upload_batches", "device_token_uses"
    return [
        # Batches are a receipt: written once, never changed or deleted.
        f"GRANT SELECT, INSERT ON {t} TO datashield_app",
        f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY",
        f"CREATE POLICY {t}_select ON {t} FOR SELECT USING (organization_id = app_current_org())",
        f"CREATE POLICY {t}_insert ON {t} FOR INSERT WITH CHECK (organization_id = app_current_org())",
        # Token uses expire after a few minutes, so the app may delete expired rows of its tenant.
        f"GRANT SELECT, INSERT, DELETE ON {u} TO datashield_app",
        f"ALTER TABLE {u} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE {u} FORCE ROW LEVEL SECURITY",
        f"CREATE POLICY {u}_select ON {u} FOR SELECT USING (organization_id = app_current_org())",
        f"CREATE POLICY {u}_insert ON {u} FOR INSERT WITH CHECK (organization_id = app_current_org())",
        f"CREATE POLICY {u}_delete ON {u} FOR DELETE USING (organization_id = app_current_org())",
    ]


def upgrade() -> None:
    # Secret rule ids such as "generic-secret-assignment" are longer than 20 characters.
    op.alter_column(
        "findings",
        "rule_id",
        existing_type=sa.String(length=20),
        type_=sa.String(length=64),
        existing_nullable=False,
    )
    # Edges have no status; a NULL resolved_at means the access is currently observed.
    op.add_column(
        "access_edges", sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True)
    )

    op.create_table(
        "device_upload_batches",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column(
            "organization_id",
            sa.UUID(),
            sa.ForeignKey(
                "organizations.id", name="fk_device_upload_batches_organization_id_organizations"
            ),
            nullable=False,
        ),
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("batch_id", sa.UUID(), nullable=False),
        sa.Column("scan_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("scan_finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("complete", sa.Boolean(), nullable=False),
        sa.Column(
            "counts",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_device_upload_batches")),
        sa.UniqueConstraint(
            "organization_id", "device_id", "batch_id", name="uq_device_upload_batches_device_batch"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "device_id"],
            ["devices.organization_id", "devices.id"],
            name="fk_device_upload_batches_device",
        ),
    )

    op.create_table(
        "device_token_uses",
        sa.Column("credential_id", sa.UUID(), nullable=False),
        sa.Column("jti", sa.String(length=128), nullable=False),
        sa.Column(
            "organization_id",
            sa.UUID(),
            sa.ForeignKey(
                "organizations.id", name="fk_device_token_uses_organization_id_organizations"
            ),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "used_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.PrimaryKeyConstraint("credential_id", "jti", name=op.f("pk_device_token_uses")),
        sa.ForeignKeyConstraint(
            ["credential_id"],
            ["device_credentials.id"],
            name="fk_device_token_uses_credential_id_device_credentials",
        ),
    )
    op.create_index(
        "ix_device_token_uses_org_expires", "device_token_uses", ["organization_id", "expires_at"]
    )

    for stmt in _security_sql():
        op.execute(sa.text(stmt))


def downgrade() -> None:
    op.drop_table("device_token_uses")
    op.drop_table("device_upload_batches")
    op.drop_column("access_edges", "resolved_at")
    op.alter_column(
        "findings",
        "rule_id",
        existing_type=sa.String(length=64),
        type_=sa.String(length=20),
        existing_nullable=False,
    )
