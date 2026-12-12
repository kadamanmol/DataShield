"""initial schema

Revision ID: 0001
Revises:
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.config import get_settings

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def _ensure_app_role() -> None:
    """Create the restricted application role if absent. It can never bypass RLS."""
    conn = op.get_bind()
    conn.execute(
        sa.text("SELECT set_config('datashield.app_pw', :pw, true)"),
        {"pw": get_settings().app_db_password.get_secret_value()},
    )
    conn.execute(
        sa.text("""
        DO $$
        BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'datashield_app') THEN
            EXECUTE format(
              'CREATE ROLE datashield_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD %L',
              current_setting('datashield.app_pw'));
          END IF;
        END $$;
    """)
    )


SECURITY_SQL = [
    # --- tenant-context helpers (read the transaction-local settings; NULL when unset) ---
    """CREATE FUNCTION app_current_org() RETURNS uuid LANGUAGE sql STABLE AS
       $$ SELECT nullif(current_setting('app.current_org_id', true), '')::uuid $$""",
    """CREATE FUNCTION app_current_user() RETURNS uuid LANGUAGE sql STABLE AS
       $$ SELECT nullif(current_setting('app.current_user_id', true), '')::uuid $$""",
    # --- least-privilege grants: no DELETE on users/orgs, no UPDATE/DELETE on audit_logs ---
    "GRANT USAGE ON SCHEMA public TO datashield_app",
    "GRANT SELECT, INSERT, UPDATE ON users TO datashield_app",
    "GRANT SELECT, INSERT, UPDATE ON organizations TO datashield_app",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON memberships TO datashield_app",
    "GRANT SELECT, INSERT ON audit_logs TO datashield_app",
    # --- row-level security (FORCE: applies even to the table owner, except superusers) ---
    "ALTER TABLE organizations ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE organizations FORCE ROW LEVEL SECURITY",
    "ALTER TABLE memberships ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE memberships FORCE ROW LEVEL SECURITY",
    "ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY",
    # organizations: visible if it is the active tenant, or the user is a member of it.
    # (No DELETE policy => deletes are denied.)
    """CREATE POLICY org_select ON organizations FOR SELECT USING (
         id = app_current_org()
         OR id IN (SELECT organization_id FROM memberships WHERE user_id = app_current_user()))""",
    "CREATE POLICY org_insert ON organizations FOR INSERT WITH CHECK (id = app_current_org())",
    """CREATE POLICY org_update ON organizations FOR UPDATE
         USING (id = app_current_org()) WITH CHECK (id = app_current_org())""",
    # memberships: a user may always see their OWN memberships (needed to list/select orgs);
    # everything else is confined to the active tenant.
    """CREATE POLICY mem_select ON memberships FOR SELECT USING (
         organization_id = app_current_org() OR user_id = app_current_user())""",
    "CREATE POLICY mem_insert ON memberships FOR INSERT WITH CHECK (organization_id = app_current_org())",
    """CREATE POLICY mem_update ON memberships FOR UPDATE
         USING (organization_id = app_current_org()) WITH CHECK (organization_id = app_current_org())""",
    "CREATE POLICY mem_delete ON memberships FOR DELETE USING (organization_id = app_current_org())",
    # audit_logs: tenant-scoped read/insert only.
    "CREATE POLICY audit_select ON audit_logs FOR SELECT USING (organization_id = app_current_org())",
    "CREATE POLICY audit_insert ON audit_logs FOR INSERT WITH CHECK (organization_id = app_current_org())",
    # audit_logs immutability: enforced by trigger so it also holds for the owner role.
    """CREATE FUNCTION audit_logs_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN
         RAISE EXCEPTION 'audit_logs is append-only' USING ERRCODE = 'insufficient_privilege';
       END $$""",
    """CREATE TRIGGER audit_logs_no_update_delete BEFORE UPDATE OR DELETE ON audit_logs
       FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable()""",
    """CREATE TRIGGER audit_logs_no_truncate BEFORE TRUNCATE ON audit_logs
       FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_immutable()""",
]


def _apply_security() -> None:
    _ensure_app_role()
    for stmt in SECURITY_SQL:
        op.execute(sa.text(stmt))


def _drop_cross_table_policies() -> None:
    # org_select references memberships, so it must go before memberships can be dropped.
    op.execute(sa.text("DROP POLICY IF EXISTS org_select ON organizations"))


def _remove_security() -> None:
    # Remaining policies/triggers/grants disappear with their tables.
    # The cluster-level role is intentionally left in place (shared across databases).
    op.execute(sa.text("DROP FUNCTION IF EXISTS audit_logs_immutable()"))
    op.execute(sa.text("DROP FUNCTION IF EXISTS app_current_org()"))
    op.execute(sa.text("DROP FUNCTION IF EXISTS app_current_user()"))


def upgrade() -> None:
    # ### commands auto generated by Alembic - please adjust! ###
    op.create_table(
        "organizations",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("slug", sa.String(length=100), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_organizations")),
        sa.UniqueConstraint("slug", name=op.f("uq_organizations_slug")),
    )
    op.create_table(
        "users",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=200), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("email = lower(email)", name=op.f("ck_users_email_lowercase")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("email", name=op.f("uq_users_email")),
    )
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column("actor_user_id", sa.UUID(), nullable=True),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("action", sa.String(length=100), nullable=False),
        sa.Column("target_type", sa.String(length=100), nullable=True),
        sa.Column("target_id", sa.String(length=100), nullable=True),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(
            ["actor_user_id"], ["users.id"], name=op.f("fk_audit_logs_actor_user_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_audit_logs_organization_id_organizations"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_logs")),
    )
    op.create_index(
        "ix_audit_logs_org_time", "audit_logs", ["organization_id", "occurred_at"], unique=False
    )
    op.create_table(
        "memberships",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "role IN ('owner','admin','analyst','viewer')", name=op.f("ck_memberships_role_valid")
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_memberships_organization_id_organizations"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_memberships_user_id_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_memberships")),
        sa.UniqueConstraint("organization_id", "user_id", name="uq_memberships_org_user"),
    )
    op.create_index("ix_memberships_user_id", "memberships", ["user_id"], unique=False)
    # ### end Alembic commands ###
    _apply_security()


def downgrade() -> None:
    _drop_cross_table_policies()
    # ### commands auto generated by Alembic - please adjust! ###
    op.drop_index("ix_memberships_user_id", table_name="memberships")
    op.drop_table("memberships")
    op.drop_index("ix_audit_logs_org_time", table_name="audit_logs")
    op.drop_table("audit_logs")
    op.drop_table("users")
    op.drop_table("organizations")
    # ### end Alembic commands ###
    _remove_security()
