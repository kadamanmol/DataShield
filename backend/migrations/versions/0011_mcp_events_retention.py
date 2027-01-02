"""mcp events retention: delete events received too long ago

- delete_old_mcp_events(p_days, p_limit): the only way events are ever deleted. The app role
  keeps no DELETE on mcp_events and sees one tenant at a time, so the cleanup
  (app.devices.mcp_events_retention) calls this SECURITY DEFINER function (run as the migration
  owner), like claim_scan_job() (0005) and schedule_scan_jobs() (0006). It deletes at most
  p_limit (never more than 10,000) of the oldest events of any tenant and returns how many.
  * p_days under 45 counts as 45, whatever the caller asks: AI-005 / AI-006 and the activity
    counts read the last 30 days at most. 0, a negative number or NULL deletes nothing.
  * Age is received_at (the server's clock), not at (the device's clock).
  * FOR UPDATE SKIP LOCKED: two cleanups at once take different rows and never wait.
  * pg_temp is last in the search_path and the table is schema-qualified, so a caller's
    temporary table can not stand in for mcp_events.
- Three policies let only the migration owner reach every tenant's events. The UPDATE one is
  what FOR UPDATE needs; its WITH CHECK (false) still refuses any change to an event.
- ix_mcp_events_received_at: finds the oldest events without reading the whole table.

Revision ID: 0011
Revises: 0009
"""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0009"
branch_labels = None
depends_on = None

# 45 is also MIN_MCP_EVENTS_RETENTION_DAYS in app.config (a test compares them).
RETENTION_FUNCTION = """
CREATE FUNCTION delete_old_mcp_events(p_days integer, p_limit integer)
RETURNS integer
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
  WITH gone AS (
    DELETE FROM public.mcp_events
     WHERE ctid = ANY (ARRAY(
             SELECT e.ctid
               FROM public.mcp_events e
              WHERE p_days > 0
                AND e.received_at < now() - make_interval(days => greatest(p_days, 45))
              ORDER BY e.received_at
              LIMIT least(p_limit, 10000)
              FOR UPDATE SKIP LOCKED))
    RETURNING 1
  )
  SELECT count(*)::integer FROM gone;
$$
"""


def _security_sql() -> list[str]:
    t = "mcp_events"
    return [
        # The app role never gets these policies; it can only call the function.
        f"CREATE POLICY {t}_retention_select ON {t} FOR SELECT TO CURRENT_USER USING (true)",
        f"""CREATE POLICY {t}_retention_lock ON {t} FOR UPDATE TO CURRENT_USER
            USING (true) WITH CHECK (false)""",
        f"CREATE POLICY {t}_retention_delete ON {t} FOR DELETE TO CURRENT_USER USING (true)",
        RETENTION_FUNCTION,
        "REVOKE ALL ON FUNCTION delete_old_mcp_events(integer, integer) FROM PUBLIC",
        "GRANT EXECUTE ON FUNCTION delete_old_mcp_events(integer, integer) TO datashield_app",
    ]


def upgrade() -> None:
    op.create_index("ix_mcp_events_received_at", "mcp_events", ["received_at"])
    for stmt in _security_sql():
        op.execute(sa.text(stmt))


def downgrade() -> None:
    op.execute(sa.text("DROP FUNCTION IF EXISTS delete_old_mcp_events(integer, integer)"))
    for name in ("delete", "lock", "select"):
        op.execute(sa.text(f"DROP POLICY IF EXISTS mcp_events_retention_{name} ON mcp_events"))
    op.drop_index("ix_mcp_events_received_at", table_name="mcp_events")
