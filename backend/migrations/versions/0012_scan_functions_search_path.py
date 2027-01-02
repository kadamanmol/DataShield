"""scan functions: a caller's temporary table can not stand in for a real one

claim_scan_job() (0005) and schedule_scan_jobs() (0006) are SECURITY DEFINER and name their tables
without a schema. Without pg_temp in the search_path, PostgreSQL looks there FIRST for tables, so
someone running SQL as the app role could have made them read a temporary table. pg_temp is now
last, as in delete_old_mcp_events() (0011).

Revision ID: 0012
Revises: 0011
"""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None

FUNCTIONS = ("claim_scan_job(text, integer, integer)", "schedule_scan_jobs(integer)")


def _set_search_path(path: str) -> None:
    for function in FUNCTIONS:
        op.execute(sa.text(f"ALTER FUNCTION public.{function} SET search_path = {path}"))


def upgrade() -> None:
    _set_search_path("pg_catalog, public, pg_temp")


def downgrade() -> None:
    _set_search_path("pg_catalog, public")
