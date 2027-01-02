"""Deletes MCP events received longer ago than MCP_EVENTS_RETENTION_DAYS, for every tenant.

Run by the worker loop (app.cloud.worker) and by `python -m app.cloud.worker --cleanup-once`.

The app role can't delete events and sees one tenant at a time, so each batch is one call of
the delete_old_mcp_events() database function (migration 0011) in its own short transaction.
The function also enforces the shortest retention and skips rows another cleanup has locked.

Age is received_at, the server's clock: a device whose clock is wrong can neither make its
events vanish early nor keep them for ever. An event resent after it was deleted is stored
again with its old `at`, so it stays outside the windows of the risks and the 7-day counts, and
is deleted again in turn.

The other growing tables need no cleanup: device_token_uses is swept on requests
(app.devices.replay; a device that stops calling leaves only its last few minutes of tokens),
device_upload_batches gets about four small rows a day per device and decides which findings are
current, and scan_jobs are kept as receipts.
"""

import logging

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings
from app.database.session import get_sessionmaker

log = logging.getLogger("datashield.devices.retention")

BATCH = 5000  # events per transaction (the function allows at most 10,000)


def delete_batch(maker: sessionmaker[Session], days: int, limit: int = BATCH) -> int:
    """Delete at most `limit` old events. Commits. Returns how many were deleted."""
    with maker() as db:
        db.execute(text("SET LOCAL statement_timeout = '60s'"))  # never hold the worker up
        deleted = db.execute(
            text("SELECT delete_old_mcp_events(:days, :limit)"), {"days": days, "limit": limit}
        ).scalar_one()
        db.commit()
    return deleted


def cleanup(
    *,
    maker: sessionmaker[Session] | None = None,
    days: int | None = None,
    limit: int = BATCH,
    max_batches: int | None = None,
) -> int:
    """Delete old events batch by batch until none are left (or max_batches are done)."""
    days = get_settings().mcp_events_retention_days if days is None else days
    if days == 0:  # keep for ever
        return 0
    maker = maker or get_sessionmaker()
    total = batches = 0
    try:
        while max_batches is None or batches < max_batches:
            deleted = delete_batch(maker, days, limit)
            total += deleted
            batches += 1
            if deleted < limit:
                break
    finally:  # batches already committed are reported even if a later one fails
        if total:
            log.info("deleted %d MCP event(s) received over %d days ago", total, days)
    return total
