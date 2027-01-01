"""Pure pieces of cloud operations (wave 2): scan schedules, the diff written on each scan
job and which permissions policy version an account's role has. No database here; unit
tested in tests/unit/test_cloud_operations.py.

The database does the scheduling itself (schedule_scan_jobs(), migration 0006); advance()
is the same rule in Python, kept in step with it by the unit tests and the DB tests.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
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
