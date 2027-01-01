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
from app.database.session import get_sessionmaker, set_org_context

log = logging.getLogger("datashield.cloud.worker")

STALE_SECONDS = 30 * 60  # a job running this long lost its worker
MAX_ATTEMPTS = 3
POLL_SECONDS = 5.0

ScanFn = Callable[[Any, str], dict[str, Any]]


@dataclass(frozen=True)
class Claimed:
    job_id: uuid.UUID
    organization_id: uuid.UUID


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
        db.commit()

    if account_status == "disabled":
        _fail(maker, c, worker_id, attempt, "account_disabled")
        return "failed"
    if not role_arn:
        _fail(maker, c, worker_id, attempt, "role_not_set")
        return "failed"

    # 2. Assume the role and scan (no database transaction held open meanwhile).
    _set_progress(maker, c, worker_id, attempt, "connecting", "Connecting to the AWS account")
    try:
        session = session_factory(role_arn, external_id)
        _set_progress(maker, c, worker_id, attempt, "scanning", "Reading buckets and IAM")
        inventory = scan_fn(session, account_id)
    except Exception as exc:
        error = scan_error(exc)
        log.warning("scan job %s failed: %s", c.job_id, error)
        _fail(maker, c, worker_id, attempt, error)
        return "failed"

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
    parser.add_argument("--poll-seconds", type=float, default=POLL_SECONDS)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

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
    while not stopping:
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
