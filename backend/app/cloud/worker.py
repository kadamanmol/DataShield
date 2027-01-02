"""Hosted AWS scan worker: `python -m app.cloud.worker` (or `make cloud-worker`).

Loop: claim the oldest queued scan job, assume the customer's role, scan, then store the
inventory, run the rules and write the job's summary in ONE transaction under that
organization's RLS context, exactly as the device upload path does (set_org_context on the
restricted app role).

Claiming is the only step that crosses tenants: the app role sees no job without a tenant
context, so it calls the claim_scan_job() database function (migration 0005), which runs as the
migration owner with FOR UPDATE SKIP LOCKED, re-queues jobs stuck in 'running' for longer than
STALE_SECONDS (failing them after MAX_ATTEMPTS) and returns only the job id and its
organization id.

Scheduling is the other cross-tenant step (wave 2): every SCHEDULE_SECONDS the loop calls
schedule_scan_jobs() (migration 0006), which queues a 'schedule' job for each verified account
whose next_scan_at has passed and that has no queued or running job, and moves next_scan_at
forward. `python -m app.cloud.worker --schedule-once` runs that step once and exits.

The loop also deletes MCP events past their retention every CLEANUP_SECONDS
(app.devices.mcp_events_retention): this is the one background process every install runs, also
without AWS. A cleanup error is logged and never stops scans. `python -m app.cloud.worker
--cleanup-once` deletes everything past its retention and exits (for cron).

The AWS session (session_factory) and the scanner (scan_fn) are injectable for tests.
Errors stored on a job are sanitised (app.cloud.connect.scan_error): an AWS operation and
code, or a short word; never an exception message.
"""

import argparse
import logging
import os
import signal
import socket
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text, update
from sqlalchemy.orm import Session, sessionmaker

from app.cloud.aws import SCANNER_VERSION
from app.cloud.aws import scan as aws_scan
from app.cloud.connect import SessionFactory, default_session_factory, scan_error
from app.cloud.ingest import ingest
from app.cloud.models import CloudAccount, ScanJob
from app.cloud.operations import run_within_budget
from app.database.session import get_sessionmaker, set_org_context
from app.devices import mcp_events_retention

log = logging.getLogger("datashield.cloud.worker")

# A running job holds a lease: the worker refreshes locked_at every HEARTBEAT_SECONDS while
# it scans, and claim_scan_job() reclaims a job only once its lease is STALE_SECONDS old
# (i.e. the worker stopped heartbeating). STALE_SECONDS must comfortably exceed
# HEARTBEAT_SECONDS so a live but momentarily slow worker is never reclaimed; the margin
# here is 5x. A scan that is still running after SCAN_BUDGET_SECONDS is ended cleanly rather
# than run unbounded (and then double-run and force-failed by the old age-based reclaim).
STALE_SECONDS = 5 * 60  # no heartbeat for this long: the worker is gone, reclaim the job
HEARTBEAT_SECONDS = 60.0  # refresh the lease this often while scanning
MAX_ATTEMPTS = 3
SCAN_BUDGET_SECONDS = 20 * 60  # overall wall-clock budget for one scan
POLL_SECONDS = 5.0
SCHEDULE_SECONDS = 60.0  # how often the loop looks for accounts due a scheduled scan
SCHEDULE_BATCH = 100  # accounts queued per call at most
CLEANUP_SECONDS = 10 * 60.0  # how often the loop deletes old MCP events
CLEANUP_MAX_BATCHES = 20  # per round, so a large backlog never keeps scans waiting long

ScanFn = Callable[..., dict[str, Any]]


@dataclass(frozen=True)
class Claimed:
    job_id: uuid.UUID
    organization_id: uuid.UUID


@dataclass(frozen=True)
class Scheduled:
    job_id: uuid.UUID
    organization_id: uuid.UUID
    cloud_account_id: uuid.UUID


def schedule(maker: sessionmaker[Session], limit: int = SCHEDULE_BATCH) -> list[Scheduled]:
    """Queue a scheduled job for every due account (at most `limit`). Commits."""
    with maker() as db:
        rows = db.execute(
            text("SELECT job_id, org_id, account_id FROM schedule_scan_jobs(:limit)"),
            {"limit": limit},
        ).all()
        db.commit()
    return [Scheduled(r[0], r[1], r[2]) for r in rows]


def schedule_once(*, maker: sessionmaker[Session] | None = None) -> list[Scheduled]:
    maker = maker or get_sessionmaker()
    queued = schedule(maker)
    if queued:
        log.info("queued %d scheduled scan(s)", len(queued))
    return queued


def default_worker_id() -> str:
    return f"{socket.gethostname()}:{os.getpid()}"[:200]


def claim(maker: sessionmaker[Session], worker_id: str) -> Claimed | None:
    """Claim the oldest queued job (and re-queue or fail stuck ones). Commits."""
    with maker() as db:
        row = db.execute(
            text("SELECT job_id, org_id FROM claim_scan_job(:w, :stale, :max)"),
            {"w": worker_id, "stale": STALE_SECONDS, "max": MAX_ATTEMPTS},
        ).first()
        db.commit()
    return Claimed(row[0], row[1]) if row else None


def _progress(stage: str, message: str) -> dict[str, str]:
    return {"stage": stage, "message": message}


def _mine(job_id: uuid.UUID, worker_id: str, attempt: int) -> list:
    """This worker still holds the job: it was not re-queued and claimed again meanwhile."""
    return [
        ScanJob.id == job_id,
        ScanJob.status == "running",
        ScanJob.locked_by == worker_id,
        ScanJob.attempts == attempt,
    ]


def _set_progress(
    maker: sessionmaker[Session], c: Claimed, worker_id: str, attempt: int, stage: str, msg: str
) -> None:
    with maker() as db:
        set_org_context(db, c.organization_id)
        db.execute(
            update(ScanJob)
            .where(*_mine(c.job_id, worker_id, attempt))
            .values(progress=_progress(stage, msg))
        )
        db.commit()


def _heartbeat(maker: sessionmaker[Session], c: Claimed, worker_id: str, attempt: int) -> bool:
    """Refresh the job's lease (locked_at) so a still-running scan is not reclaimed as stale.

    Returns False when the update matched no row, i.e. the job is no longer ours: it was
    reclaimed and another worker took it over, so this worker must stop.
    """
    with maker() as db:
        set_org_context(db, c.organization_id)
        result = db.execute(
            update(ScanJob)
            .where(*_mine(c.job_id, worker_id, attempt))
            .values(locked_at=datetime.now(UTC))
        )
        db.commit()
    return result.rowcount == 1


def _fail(maker: sessionmaker[Session], c: Claimed, worker_id: str, attempt: int, error: str):
    with maker() as db:
        set_org_context(db, c.organization_id)
        db.execute(
            update(ScanJob)
            .where(*_mine(c.job_id, worker_id, attempt))
            .values(
                status="failed",
                finished_at=datetime.now(UTC),
                error=error,
                locked_by=None,
                locked_at=None,
                progress=_progress("failed", "The scan failed"),
            )
        )
        db.commit()


def process(
    maker: sessionmaker[Session],
    c: Claimed,
    worker_id: str,
    *,
    session_factory: SessionFactory = default_session_factory,
    scan_fn: ScanFn = aws_scan,
) -> str:
    """Run one claimed job to its end. Returns the job's final status."""
    # 1. What to scan (read under the organization's context).
    with maker() as db:
        set_org_context(db, c.organization_id)
        job = db.execute(select(ScanJob).where(ScanJob.id == c.job_id)).scalar_one()
        account = db.execute(
            select(CloudAccount).where(CloudAccount.id == job.cloud_account_id)
        ).scalar_one()
        attempt = job.attempts
        account_pk, account_id = account.id, account.account_id
        role_arn, external_id, account_status = (
            account.role_arn,
            account.external_id,
            account.status,
        )
        regions = list(account.regions or [])
        db.commit()

    if account_status == "disabled":
        _fail(maker, c, worker_id, attempt, "account_disabled")
        return "failed"
    if not role_arn:
        _fail(maker, c, worker_id, attempt, "role_not_set")
        return "failed"

    # 2. Assume the role and scan (no database transaction held open meanwhile). The scan
    #    runs under a wall-clock budget in its own thread, and we heartbeat the lease while
    #    it works so it is not reclaimed mid-scan (which would otherwise double-run the
    #    account and force-fail the job after MAX_ATTEMPTS).
    _set_progress(maker, c, worker_id, attempt, "connecting", "Connecting to the AWS account")

    def _run_scan() -> dict[str, Any]:
        session = session_factory(role_arn, external_id)
        # The account's chosen regions; with none, the scanner reads every opted-in region.
        if regions:
            return scan_fn(session, account_id, regions=regions)
        return scan_fn(session, account_id)

    _set_progress(maker, c, worker_id, attempt, "scanning", "Reading buckets and IAM")
    outcome = run_within_budget(
        _run_scan,
        budget_seconds=SCAN_BUDGET_SECONDS,
        heartbeat_seconds=HEARTBEAT_SECONDS,
        heartbeat=lambda: _heartbeat(maker, c, worker_id, attempt),
    )
    if outcome.status == "lost_lease":
        # Reclaimed and taken over by another worker: leave the result to it, write nothing.
        log.warning("scan job %s was taken over while scanning; result dropped", c.job_id)
        return "taken_over"
    if outcome.status == "timed_out":
        log.warning("scan job %s exceeded the %ds budget", c.job_id, SCAN_BUDGET_SECONDS)
        _fail(maker, c, worker_id, attempt, "scan_timeout")
        return "failed"
    if outcome.status == "error":
        error = scan_error(outcome.error or RuntimeError())
        log.warning("scan job %s failed: %s", c.job_id, error)
        _fail(maker, c, worker_id, attempt, error)
        return "failed"
    inventory = outcome.result

    # 3. Store, run the rules and finish the job in one transaction.
    try:
        with maker() as db:
            set_org_context(db, c.organization_id)
            result = ingest(db, c.organization_id, account_pk, inventory)
            status = "partial" if result.partial else "succeeded"
            done = db.execute(
                update(ScanJob)
                .where(*_mine(c.job_id, worker_id, attempt))
                .values(
                    status=status,
                    finished_at=datetime.now(UTC),
                    summary=result.summary,
                    diff=result.diff,
                    error=None,
                    scanner_version=str(inventory.get("scanner_version") or SCANNER_VERSION)[:50],
                    locked_by=None,
                    locked_at=None,
                    progress=_progress("done", "Scan finished"),
                )
                .returning(ScanJob.id)
            ).first()
            if done is None:
                # Re-queued and taken by another worker meanwhile: leave the result to it.
                db.rollback()
                log.warning("scan job %s was taken over; result dropped", c.job_id)
                return "taken_over"
            db.execute(
                update(CloudAccount)
                .where(CloudAccount.id == account_pk)
                .values(coverage=inventory.get("coverage"), updated_at=datetime.now(UTC))
            )
            db.commit()
    except Exception as exc:
        log.exception("storing scan job %s failed", c.job_id)
        _fail(maker, c, worker_id, attempt, scan_error(exc))
        return "failed"
    log.info(
        "scan job %s %s: findings=%d resolved=%d missing=%d",
        c.job_id,
        status,
        result.findings,
        result.resolved_findings,
        result.missing_assets,
    )
    return status


def run_once(
    *,
    worker_id: str | None = None,
    maker: sessionmaker[Session] | None = None,
    session_factory: SessionFactory = default_session_factory,
    scan_fn: ScanFn = aws_scan,
) -> uuid.UUID | None:
    """Claim and run at most one job. Returns its id, or None when the queue was empty."""
    maker = maker or get_sessionmaker()
    worker_id = worker_id or default_worker_id()
    claimed = claim(maker, worker_id)
    if claimed is None:
        return None
    process(maker, claimed, worker_id, session_factory=session_factory, scan_fn=scan_fn)
    return claimed.job_id


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cloud.worker")
    parser.add_argument("--once", action="store_true", help="run at most one job, then exit")
    parser.add_argument(
        "--schedule-once",
        action="store_true",
        help="queue the scans that are due by schedule, then exit (runs no scan)",
    )
    parser.add_argument(
        "--cleanup-once",
        action="store_true",
        help="delete MCP events past their retention, then exit (runs no scan)",
    )
    parser.add_argument("--poll-seconds", type=float, default=POLL_SECONDS)
    parser.add_argument("--schedule-seconds", type=float, default=SCHEDULE_SECONDS)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    if args.schedule_once:
        schedule_once()
        return 0
    if args.cleanup_once:
        mcp_events_retention.cleanup()
        return 0
    if args.once:
        run_once()
        return 0

    stopping = False

    def stop(*_: Any) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    worker_id = default_worker_id()
    log.info("cloud scan worker %s started", worker_id)
    next_schedule = next_cleanup = 0.0
    while not stopping:
        if time.monotonic() >= next_schedule:
            try:
                schedule_once()
            except Exception:
                log.exception("scheduler error")
            next_schedule = time.monotonic() + args.schedule_seconds
        if time.monotonic() >= next_cleanup:
            try:
                mcp_events_retention.cleanup(max_batches=CLEANUP_MAX_BATCHES)
            except Exception:
                log.exception("MCP events cleanup error")
            next_cleanup = time.monotonic() + CLEANUP_SECONDS
        try:
            job = run_once(worker_id=worker_id)
        except Exception:
            log.exception("worker loop error")
            job = None
        if job is None and not stopping:
            time.sleep(args.poll_seconds)
    log.info("cloud scan worker %s stopped", worker_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
