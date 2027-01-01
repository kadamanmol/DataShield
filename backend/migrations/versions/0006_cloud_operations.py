"""cloud operations: scan schedules, scan triggers and diffs (wave 2, C2)

- cloud_accounts.scan_schedule ('off','daily','weekly', default 'daily') and next_scan_at.
  Existing verified accounts get their first scheduled scan a day from now.
- scan_jobs.trigger ('manual','schedule', default 'manual') and scan_jobs.diff (jsonb
  {new_findings, resolved_findings, new_assets, missing_assets}, written by the worker).
- schedule_scan_jobs(p_limit): the scheduler's one cross-tenant step, like claim_scan_job()
  (0005). The worker runs as the restricted app role, which sees no account without a tenant
  context, so this SECURITY DEFINER function (run as the migration owner) queues a 'schedule'
  job for each verified account whose next_scan_at has passed and that has no queued or
  running job, and moves next_scan_at forward by whole schedule intervals past now (a daily
  scan keeps its time of day). Accounts are locked FOR UPDATE SKIP LOCKED, so two workers, or
  a scan request holding the account's row lock, never give an account two active jobs. It
  returns only job, organization and account ids.
- Two policies let only the migration owner read and update every tenant's cloud_accounts
  (the app role never gets them; scan_jobs already has scan_jobs_claim from 0005).
- New asset types rds_instance, kms_key, cloudtrail_trail need no change: assets.asset_type
  has no CHECK constraint.

Revision ID: 0006
Revises: 0005
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

SCHEDULE_FUNCTION = """
CREATE FUNCTION schedule_scan_jobs(p_limit integer)
RETURNS TABLE (job_id uuid, org_id uuid, account_id uuid)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  WITH due AS (
    SELECT a.id, a.organization_id, a.next_scan_at,
           CASE a.scan_schedule WHEN 'weekly' THEN interval '7 days'
                                ELSE interval '1 day' END AS step
      FROM cloud_accounts a
     WHERE a.status = 'verified'
       AND a.role_arn IS NOT NULL
       AND a.scan_schedule IN ('daily', 'weekly')
       AND a.next_scan_at IS NOT NULL
       AND a.next_scan_at <= now()
       AND NOT EXISTS (
             SELECT 1 FROM scan_jobs j
              WHERE j.organization_id = a.organization_id
                AND j.cloud_account_id = a.id
                AND j.status IN ('queued', 'running'))
     ORDER BY a.next_scan_at, a.id
     LIMIT p_limit
     FOR UPDATE OF a SKIP LOCKED
  ), moved AS (
    UPDATE cloud_accounts c
       SET next_scan_at = d.next_scan_at + d.step * (
             floor(extract(epoch FROM now() - d.next_scan_at) / extract(epoch FROM d.step))
             + 1)::double precision
      FROM due d
     WHERE c.id = d.id
    RETURNING c.id, c.organization_id
  )
  INSERT INTO scan_jobs (organization_id, cloud_account_id, scan_type, status, "trigger",
                         progress)
  SELECT m.organization_id, m.id, 'aws_inventory', 'queued', 'schedule',
         '{"stage": "queued", "message": "Waiting for the scanner"}'::jsonb
    FROM moved m
  RETURNING id, organization_id, cloud_account_id;
$$
"""


def _security_sql() -> list[str]:
    return [
        # Only the migration owner (the role schedule_scan_jobs runs as) sees every tenant's
        # accounts. The app role never gets these policies; it can only call the function.
        """CREATE POLICY cloud_accounts_schedule_select ON cloud_accounts FOR SELECT
           TO CURRENT_USER USING (true)""",
        """CREATE POLICY cloud_accounts_schedule_update ON cloud_accounts FOR UPDATE
           TO CURRENT_USER USING (true) WITH CHECK (true)""",
        SCHEDULE_FUNCTION,
        "REVOKE ALL ON FUNCTION schedule_scan_jobs(integer) FROM PUBLIC",
        "GRANT EXECUTE ON FUNCTION schedule_scan_jobs(integer) TO datashield_app",
    ]


def upgrade() -> None:
    op.add_column(
        "cloud_accounts",
        sa.Column(
            "scan_schedule",
            sa.String(length=10),
            server_default=sa.text("'daily'"),
            nullable=False,
        ),
    )
    op.add_column(
        "cloud_accounts",
        sa.Column("next_scan_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_cloud_accounts_scan_schedule_valid"),
        "cloud_accounts",
        "scan_schedule IN ('off','daily','weekly')",
    )
    op.add_column(
        "scan_jobs",
        sa.Column(
            "trigger",
            sa.String(length=20),
            server_default=sa.text("'manual'"),
            nullable=False,
        ),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("diff", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_scan_jobs_trigger_valid"),
        "scan_jobs",
        "\"trigger\" IN ('manual','schedule')",
    )

    for stmt in _security_sql():
        op.execute(sa.text(stmt))

    # Accounts connected before schedules existed: the first scheduled scan a day from now.
    op.execute(
        sa.text(
            "UPDATE cloud_accounts SET next_scan_at = now() + interval '1 day' "
            "WHERE status = 'verified' AND next_scan_at IS NULL"
        )
    )


def downgrade() -> None:
    op.execute(sa.text("DROP FUNCTION IF EXISTS schedule_scan_jobs(integer)"))
    op.execute(sa.text("DROP POLICY IF EXISTS cloud_accounts_schedule_update ON cloud_accounts"))
    op.execute(sa.text("DROP POLICY IF EXISTS cloud_accounts_schedule_select ON cloud_accounts"))
    op.drop_constraint(op.f("ck_scan_jobs_trigger_valid"), "scan_jobs", type_="check")
    op.drop_column("scan_jobs", "diff")
    op.drop_column("scan_jobs", "trigger")
    op.drop_constraint(
        op.f("ck_cloud_accounts_scan_schedule_valid"), "cloud_accounts", type_="check"
    )
    op.drop_column("cloud_accounts", "next_scan_at")
    op.drop_column("cloud_accounts", "scan_schedule")
