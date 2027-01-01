"""cloud accounts, scan jobs and source facts on assets and accessors (AWS scanner v1)

- cloud_accounts and scan_jobs: tenant tables with forced RLS, like every other one.
- claim_scan_job(): the one cross-tenant step of the scan worker. The worker connects as the
  restricted app role, which sees no job without a tenant context, so it claims the oldest
  queued job through this SECURITY DEFINER function (run as the migration owner, FOR UPDATE
  SKIP LOCKED). It only moves jobs between queued / running / failed and returns the job id and
  its organization id; everything else the worker does runs under that organization's context.
- assets.attributes, accessors.attributes: nullable jsonb for source facts (bucket settings,
  IAM identity facts). Device rows keep NULL.

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

TENANT_TABLES = ["cloud_accounts", "scan_jobs"]

CLAIM_FUNCTION = """
CREATE FUNCTION claim_scan_job(p_worker text, p_stale_seconds integer, p_max_attempts integer)
RETURNS TABLE (job_id uuid, org_id uuid)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  -- A job running for too long lost its worker: give up after the last attempt ...
  UPDATE scan_jobs
     SET status = 'failed', finished_at = now(), locked_by = NULL, locked_at = NULL,
         error = 'worker_timeout',
         progress = '{"stage": "failed", "message": "The scan stopped responding"}'::jsonb
   WHERE status = 'running'
     AND locked_at < now() - make_interval(secs => p_stale_seconds)
     AND attempts >= p_max_attempts;
  -- ... otherwise put it back in the queue.
  UPDATE scan_jobs
     SET status = 'queued', locked_by = NULL, locked_at = NULL,
         progress = '{"stage": "queued", "message": "Waiting to retry"}'::jsonb
   WHERE status = 'running'
     AND locked_at < now() - make_interval(secs => p_stale_seconds);
  UPDATE scan_jobs AS j
     SET status = 'running', locked_by = p_worker, locked_at = now(), started_at = now(),
         finished_at = NULL, error = NULL, attempts = j.attempts + 1,
         progress = '{"stage": "starting", "message": "Starting the scan"}'::jsonb
   WHERE j.id = (SELECT q.id FROM scan_jobs q
                  WHERE q.status = 'queued'
                  ORDER BY q.created_at, q.id
                  LIMIT 1
                  FOR UPDATE SKIP LOCKED)
  RETURNING j.id, j.organization_id;
$$
"""


def _security_sql() -> list[str]:
    stmts: list[str] = []
    for t in TENANT_TABLES:
        # No DELETE: accounts are disabled, jobs are kept as receipts.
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
    stmts += [
        # Only the migration owner (the role claim_scan_job runs as) sees every tenant's jobs.
        # The app role never gets this policy; it can only call the function.
        """CREATE POLICY scan_jobs_claim ON scan_jobs FOR ALL TO CURRENT_USER
           USING (true) WITH CHECK (true)""",
        CLAIM_FUNCTION,
        "REVOKE ALL ON FUNCTION claim_scan_job(text, integer, integer) FROM PUBLIC",
        "GRANT EXECUTE ON FUNCTION claim_scan_job(text, integer, integer) TO datashield_app",
    ]
    return stmts


def upgrade() -> None:
    op.add_column(
        "assets",
        sa.Column("attributes", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "accessors",
        sa.Column("attributes", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )

    op.create_table(
        "cloud_accounts",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column(
            "organization_id",
            sa.UUID(),
            sa.ForeignKey(
                "organizations.id", name="fk_cloud_accounts_organization_id_organizations"
            ),
            nullable=False,
        ),
        sa.Column("provider", sa.String(length=20), nullable=False),
        sa.Column("account_id", sa.String(length=12), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("role_arn", sa.String(length=2048), nullable=True),
        sa.Column("external_id", sa.String(length=64), nullable=False),
        sa.Column(
            "regions",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "status", sa.String(length=20), server_default=sa.text("'pending'"), nullable=False
        ),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_verify_error", sa.String(length=500), nullable=True),
        sa.Column("coverage", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "created_by",
            sa.UUID(),
            sa.ForeignKey("users.id", name="fk_cloud_accounts_created_by_users"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_cloud_accounts")),
        sa.UniqueConstraint("organization_id", "id", name="uq_cloud_accounts_org_id"),
        sa.UniqueConstraint(
            "organization_id",
            "provider",
            "account_id",
            name="uq_cloud_accounts_org_provider_account",
        ),
        sa.CheckConstraint("provider IN ('aws')", name=op.f("ck_cloud_accounts_provider_valid")),
        sa.CheckConstraint(
            "status IN ('pending','verified','failed','disabled')",
            name=op.f("ck_cloud_accounts_status_valid"),
        ),
        sa.CheckConstraint(
            "account_id ~ '^[0-9]{12}$'", name=op.f("ck_cloud_accounts_account_id_valid")
        ),
    )

    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column(
            "organization_id",
            sa.UUID(),
            sa.ForeignKey("organizations.id", name="fk_scan_jobs_organization_id_organizations"),
            nullable=False,
        ),
        sa.Column("cloud_account_id", sa.UUID(), nullable=False),
        sa.Column(
            "scan_type",
            sa.String(length=30),
            server_default=sa.text("'aws_inventory'"),
            nullable=False,
        ),
        sa.Column(
            "status", sa.String(length=20), server_default=sa.text("'queued'"), nullable=False
        ),
        sa.Column(
            "requested_by",
            sa.UUID(),
            sa.ForeignKey("users.id", name="fk_scan_jobs_requested_by_users"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("progress", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("summary", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("error", sa.String(length=500), nullable=True),
        sa.Column("scanner_version", sa.String(length=50), nullable=True),
        sa.Column("locked_by", sa.String(length=200), nullable=True),
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_jobs")),
        sa.ForeignKeyConstraint(
            ["organization_id", "cloud_account_id"],
            ["cloud_accounts.organization_id", "cloud_accounts.id"],
            name="fk_scan_jobs_cloud_account",
        ),
        sa.CheckConstraint(
            "scan_type IN ('aws_inventory')", name=op.f("ck_scan_jobs_scan_type_valid")
        ),
        sa.CheckConstraint(
            "status IN ('queued','running','succeeded','partial','failed')",
            name=op.f("ck_scan_jobs_status_valid"),
        ),
    )
    op.create_index("ix_scan_jobs_status_created", "scan_jobs", ["status", "created_at"])
    op.create_index(
        "ix_scan_jobs_org_account_created",
        "scan_jobs",
        ["organization_id", "cloud_account_id", "created_at"],
    )

    for stmt in _security_sql():
        op.execute(sa.text(stmt))


def downgrade() -> None:
    # Policies and grants disappear with their tables; the function does not.
    op.execute(sa.text("DROP FUNCTION IF EXISTS claim_scan_job(text, integer, integer)"))
    op.drop_table("scan_jobs")
    op.drop_table("cloud_accounts")
    op.drop_column("accessors", "attributes")
    op.drop_column("assets", "attributes")
