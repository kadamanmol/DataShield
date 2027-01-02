"""Pure pieces of cloud operations (wave 2): scan schedules, the diff written on each scan
job and which permissions policy version an account's role has. No database here; unit
tested in tests/unit/test_cloud_operations.py.

The database does the scheduling itself (schedule_scan_jobs(), migration 0006); advance()
is the same rule in Python, kept in step with it by the unit tests and the DB tests.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

SCHEDULE_INTERVALS: dict[str, timedelta] = {
    "daily": timedelta(days=1),
    "weekly": timedelta(days=7),
}
SCHEDULES = ("off", *SCHEDULE_INTERVALS)
DIFF_KEYS = ("new_findings", "resolved_findings", "new_assets", "missing_assets")

# Permissions only policy v2 grants (docs/product/features/wave-2-contract.md): an account
# whose last verify or scan shows one of these granted, and none refused, has the v2 role.
V2_PERMISSIONS = (
    "rds:DescribeDBInstances",
    "kms:ListKeys",
    "kms:DescribeKey",
    "kms:GetKeyRotationStatus",
    "kms:GetKeyPolicy",
    "kms:ListAliases",
    "cloudtrail:DescribeTrails",
    "cloudtrail:GetTrailStatus",
    "cloudtrail:GetEventSelectors",
    "ec2:DescribeRegions",
)
GRANTED = ("ok", "partial")
REFUSED = ("denied",)


def first_scan_at(schedule: str, now: datetime) -> datetime | None:
    """next_scan_at when a schedule is set (or an account is verified): now + one interval;
    None for 'off'."""
    step = SCHEDULE_INTERVALS.get(schedule)
    return now + step if step else None


def advance(next_at: datetime, now: datetime, schedule: str) -> datetime:
    """next_scan_at after a scheduled job is queued: forward by whole intervals until it is
    past now, so a daily scan keeps its time of day even after the worker was down."""
    step = SCHEDULE_INTERVALS[schedule]
    if next_at > now:
        return next_at
    behind = (now - next_at).total_seconds() / step.total_seconds()
    return next_at + step * (math.floor(behind) + 1)


def is_due(
    *,
    status: str,
    role_arn: str | None,
    schedule: str,
    next_at: datetime | None,
    now: datetime,
    has_active_job: bool,
) -> bool:
    """Whether the scheduler queues a job for an account (schedule_scan_jobs()'s WHERE)."""
    return (
        status == "verified"
        and bool(role_arn)
        and schedule in SCHEDULE_INTERVALS
        and next_at is not None
        and next_at <= now
        and not has_active_job
    )


def scan_diff(
    *,
    open_before: Iterable[str],
    produced: Iterable[str],
    resolved_findings: int,
    active_assets_before: Iterable[str],
    seen_assets: Iterable[str],
    missing_assets: int,
) -> dict[str, int]:
    """scan_jobs.diff: findings open now that were not open before the scan (new or
    reopened), findings the scan resolved, assets seen that were not active before (new or
    back from missing), and assets the scan marked missing. Keys are dedup keys and asset
    external keys."""
    open_set, active_set = set(open_before), set(active_assets_before)
    return {
        "new_findings": len(set(produced) - open_set),
        "resolved_findings": resolved_findings,
        "new_assets": len(set(seen_assets) - active_set),
        "missing_assets": missing_assets,
    }


@dataclass(frozen=True)
class BudgetOutcome:
    """The result of running a scan under a time budget with a lease heartbeat.

    - "done": the work finished; `result` is its return value.
    - "error": the work raised; `error` is the exception (the worker sanitises it).
    - "timed_out": the work did not finish within the budget. It is abandoned (it cannot be
      cancelled mid-call, but its per-call timeouts bound how long it runs on); the worker
      ends the job cleanly rather than letting it run unbounded and be force-failed later.
    - "lost_lease": a heartbeat found the job was no longer this worker's (it had been
      reclaimed and taken over), so the work is abandoned and nothing is written for it.
    """

    status: str
    result: Any | None = None
    error: BaseException | None = None


def run_within_budget(
    work: Callable[[], Any],
    *,
    budget_seconds: float,
    heartbeat_seconds: float,
    heartbeat: Callable[[], bool],
    monotonic: Callable[[], float] = time.monotonic,
) -> BudgetOutcome:
    """Run `work` in a worker thread, calling `heartbeat` every `heartbeat_seconds` until it
    finishes or `budget_seconds` elapses.

    The heartbeat keeps the job's lease fresh so a still-running scan is never reclaimed as
    stale by another worker (that is what prevents two workers from running the same account
    at once). `heartbeat` returns False when the job is no longer ours — then we stop,
    because a second worker has already taken over. A scan that cannot be interrupted is run
    in its own thread so the heartbeats keep ticking while it blocks on AWS.
    """
    pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aws-scan")
    try:
        future = pool.submit(work)
        deadline = monotonic() + budget_seconds
        while True:
            remaining = deadline - monotonic()
            if remaining <= 0:
                return BudgetOutcome("timed_out")
            try:
                return BudgetOutcome(
                    "done", result=future.result(timeout=min(heartbeat_seconds, remaining))
                )
            except FutureTimeout:
                pass
            except Exception as exc:  # noqa: BLE001 - surfaced to the worker, which sanitises it
                return BudgetOutcome("error", error=exc)
            if not heartbeat():
                return BudgetOutcome("lost_lease")
    finally:
        # The in-flight AWS call cannot be cancelled; do not block on it (its own per-call
        # timeouts bound how long it runs on after we stop waiting).
        pool.shutdown(wait=False, cancel_futures=True)


def policy_version(coverage: Iterable[Mapping[str, Any]] | None) -> int:
    """2 when the coverage (from verify or the last scan) shows a policy v2 permission
    granted and none of them refused; otherwise 1 (including no coverage yet)."""
    statuses = [
        c.get("status")
        for c in coverage or []
        if isinstance(c, Mapping) and c.get("permission") in V2_PERMISSIONS
    ]
    if any(s in REFUSED for s in statuses):
        return 1
    return 2 if any(s in GRANTED for s in statuses) else 1
