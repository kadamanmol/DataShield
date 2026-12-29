"""devices, enrollment and the shared exposure model

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

TENANT_TABLES = [
    "devices",
    "device_enrollment_tokens",
    "device_credentials",
    "assets",
    "accessors",
    "access_edges",
    "findings",
]


def _id() -> sa.Column:
    return sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False)


def _org(table: str) -> sa.Column:
    return sa.Column(
        "organization_id",
        sa.UUID(),
        sa.ForeignKey("organizations.id", name=f"fk_{table}_organization_id_organizations"),
        nullable=False,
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
    for t in TENANT_TABLES:
        # No DELETE anywhere: devices are revoked, assets retired, findings resolved.
        stmts += [
            f"GRANT SELECT, INSERT, UPDATE ON {t} TO datashield_app",
            f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY {t}_select ON {t} FOR SELECT USING (organization_id = app_current_org())",
            f"CREATE POLICY {t}_insert ON {t} FOR INSERT WITH CHECK (organization_id = app_current_org())",
            f"""CREATE POLICY {t}_update ON {t} FOR UPDATE
                USING (organization_id = app_current_org())
                WITH CHECK (organization_id = app_current_org())""",
        ]
    # Pre-tenant lookups. Enrollment and device login must find ONE row before the tenant is
    # known. These read-only policies expose a row only on an exact match of a value the caller
    # had to know already, set transaction-locally by the server:
    #  - an enrollment token's SHA-256 (the token itself is a 256-bit secret);
    #  - a credential id (public, but the row holds only a public key; the signed device token
    #    must still verify against it).
    stmts += [
        """CREATE POLICY device_enrollment_tokens_lookup ON device_enrollment_tokens FOR SELECT
           USING (token_hash = nullif(current_setting('app.lookup_token_hash', true), ''))""",
        """CREATE POLICY device_credentials_lookup ON device_credentials FOR SELECT
           USING (id = nullif(current_setting('app.lookup_credential_id', true), '')::uuid)""",
    ]
    return stmts


def upgrade() -> None:
    op.create_table(
        "devices",
        _id(),
        _org("devices"),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("platform", sa.String(length=20), nullable=False),
        sa.Column("os_version", sa.String(length=100), nullable=True),
        sa.Column("agent_version", sa.String(length=50), nullable=True),
        sa.Column(
            "status", sa.String(length=20), server_default=sa.text("'active'"), nullable=False
        ),
        sa.Column(
            "enrolled_by_user_id",
            sa.UUID(),
            sa.ForeignKey("users.id", name="fk_devices_enrolled_by_user_id_users"),
            nullable=True,
        ),
        _ts("enrolled_at"),
        _ts("last_seen_at", default=False, nullable=True),
        _ts("revoked_at", default=False, nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_devices")),
        sa.UniqueConstraint("organization_id", "id", name="uq_devices_org_id"),
        sa.CheckConstraint(
            "platform IN ('macos','windows','linux')", name=op.f("ck_devices_platform_valid")
        ),
        sa.CheckConstraint("status IN ('active','revoked')", name=op.f("ck_devices_status_valid")),
    )
    op.create_index("ix_devices_organization_id", "devices", ["organization_id"])

    op.create_table(
        "device_enrollment_tokens",
        _id(),
        _org("device_enrollment_tokens"),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "created_by_user_id",
            sa.UUID(),
            sa.ForeignKey("users.id", name="fk_device_enrollment_tokens_created_by_user_id_users"),
            nullable=False,
        ),
        _ts("created_at"),
        _ts("expires_at", default=False),
        _ts("used_at", default=False, nullable=True),
        sa.Column("used_by_device_id", sa.UUID(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_device_enrollment_tokens")),
        sa.UniqueConstraint("token_hash", name="uq_device_enrollment_tokens_token_hash"),
        sa.ForeignKeyConstraint(
            ["organization_id", "used_by_device_id"],
            ["devices.organization_id", "devices.id"],
            name="fk_device_enrollment_tokens_used_by_device",
        ),
    )
    op.create_index(
        "ix_device_enrollment_tokens_organization_id",
        "device_enrollment_tokens",
        ["organization_id"],
    )

    op.create_table(
        "device_credentials",
        _id(),
        _org("device_credentials"),
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column(
            "algorithm", sa.String(length=20), server_default=sa.text("'EdDSA'"), nullable=False
        ),
        sa.Column("public_key", sa.Text(), nullable=False),
        _ts("created_at"),
        _ts("revoked_at", default=False, nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_device_credentials")),
        sa.ForeignKeyConstraint(
            ["organization_id", "device_id"],
            ["devices.organization_id", "devices.id"],
            name="fk_device_credentials_device",
        ),
        sa.CheckConstraint(
            "algorithm IN ('EdDSA')", name=op.f("ck_device_credentials_algorithm_valid")
        ),
    )
    op.create_index(
        "ix_device_credentials_organization_id", "device_credentials", ["organization_id"]
    )
    op.create_index("ix_device_credentials_device_id", "device_credentials", ["device_id"])

    op.create_table(
        "assets",
        _id(),
        _org("assets"),
        sa.Column("source_kind", sa.String(length=20), nullable=False),
        sa.Column("source_id", sa.UUID(), nullable=False),
        sa.Column("asset_type", sa.String(length=30), nullable=False),
        sa.Column("external_key", sa.String(length=255), nullable=False),
        sa.Column("display_path", sa.Text(), nullable=True),
        sa.Column("parent_asset_id", sa.UUID(), nullable=True),
        sa.Column(
            "state", sa.String(length=20), server_default=sa.text("'active'"), nullable=False
        ),
        _ts("first_seen_at"),
        _ts("last_seen_at"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assets")),
        sa.UniqueConstraint("organization_id", "id", name="uq_assets_org_id"),
        sa.UniqueConstraint("organization_id", "external_key", name="uq_assets_org_external_key"),
        sa.ForeignKeyConstraint(
            ["organization_id", "parent_asset_id"],
            ["assets.organization_id", "assets.id"],
            name="fk_assets_parent",
        ),
        sa.CheckConstraint(
            "source_kind IN ('device','cloud_account')", name=op.f("ck_assets_source_kind_valid")
        ),
        sa.CheckConstraint(
            "state IN ('active','not_observed','missing','retired')",
            name=op.f("ck_assets_state_valid"),
        ),
    )
    op.create_index(
        "ix_assets_org_source", "assets", ["organization_id", "source_kind", "source_id"]
    )

    op.create_table(
        "accessors",
        _id(),
        _org("accessors"),
        sa.Column("accessor_type", sa.String(length=30), nullable=False),
        sa.Column("source_kind", sa.String(length=20), nullable=False),
        sa.Column("source_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("product", sa.String(length=100), nullable=True),
        sa.Column("version", sa.String(length=50), nullable=True),
        sa.Column("external_key", sa.String(length=255), nullable=False),
        _ts("first_seen_at"),
        _ts("last_seen_at"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_accessors")),
        sa.UniqueConstraint("organization_id", "id", name="uq_accessors_org_id"),
        sa.UniqueConstraint(
            "organization_id", "external_key", name="uq_accessors_org_external_key"
        ),
        sa.CheckConstraint(
            "source_kind IN ('device','cloud_account')",
            name=op.f("ck_accessors_source_kind_valid"),
        ),
    )
    op.create_index(
        "ix_accessors_org_source", "accessors", ["organization_id", "source_kind", "source_id"]
    )

    op.create_table(
        "access_edges",
        _id(),
        _org("access_edges"),
        sa.Column("accessor_id", sa.UUID(), nullable=False),
        sa.Column("asset_id", sa.UUID(), nullable=False),
        sa.Column("can_read", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("can_write", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("can_send_out", sa.Boolean(), nullable=True),
        sa.Column("evidence_kind", sa.String(length=30), nullable=False),
        sa.Column(
            "evidence",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("confidence", sa.String(length=20), nullable=False),
        _ts("first_seen_at"),
        _ts("last_seen_at"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_access_edges")),
        sa.UniqueConstraint(
            "organization_id",
            "accessor_id",
            "asset_id",
            "evidence_kind",
            name="uq_access_edges_org_accessor_asset_kind",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "accessor_id"],
            ["accessors.organization_id", "accessors.id"],
            name="fk_access_edges_accessor",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            name="fk_access_edges_asset",
        ),
        sa.CheckConstraint(
            "confidence IN ('observed','effective','inferred')",
            name=op.f("ck_access_edges_confidence_valid"),
        ),
    )
    op.create_index("ix_access_edges_org_asset", "access_edges", ["organization_id", "asset_id"])

    op.create_table(
        "findings",
        _id(),
        _org("findings"),
        sa.Column("rule_id", sa.String(length=20), nullable=False),
        sa.Column("rule_version", sa.String(length=20), nullable=False),
        sa.Column("severity", sa.String(length=10), nullable=False),
        sa.Column("status", sa.String(length=20), server_default=sa.text("'open'"), nullable=False),
        sa.Column("asset_id", sa.UUID(), nullable=True),
        sa.Column("accessor_id", sa.UUID(), nullable=True),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("dedup_key", sa.String(length=128), nullable=False),
        _ts("first_seen_at"),
        _ts("last_seen_at"),
        _ts("resolved_at", default=False, nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_findings")),
        sa.UniqueConstraint("organization_id", "dedup_key", name="uq_findings_org_dedup_key"),
        sa.ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            name="fk_findings_asset",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "accessor_id"],
            ["accessors.organization_id", "accessors.id"],
            name="fk_findings_accessor",
        ),
        sa.CheckConstraint(
            "severity IN ('low','medium','high','critical')",
            name=op.f("ck_findings_severity_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('open','resolved','suppressed')", name=op.f("ck_findings_status_valid")
        ),
    )
    op.create_index(
        "ix_findings_org_status_severity", "findings", ["organization_id", "status", "severity"]
    )

    for stmt in _security_sql():
        op.execute(sa.text(stmt))


def downgrade() -> None:
    # Policies and grants disappear with their tables. Reverse dependency order.
    for t in reversed(TENANT_TABLES):
        op.drop_table(t)
