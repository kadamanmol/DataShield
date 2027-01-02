"""Pure pieces of cloud operations (app.cloud.operations): schedule intervals and how
next_scan_at moves, which accounts are due, the scan diff and the policy version; plus the
wave 2 fields of the API schemas. The database side (schedule_scan_jobs(), the worker, the
API) is in tests/test_cloud_operations.py."""

import threading
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from app.cloud import operations
from app.cloud.schemas import CloudAccountUpdate, ScanJobOut

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)


def test_first_scan_at():
    assert operations.first_scan_at("daily", NOW) == NOW + DAY
    assert operations.first_scan_at("weekly", NOW) == NOW + 7 * DAY
    assert operations.first_scan_at("off", NOW) is None
    assert operations.SCHEDULES == ("off", "daily", "weekly")


@pytest.mark.parametrize(
    ("next_at", "schedule", "expected"),
    [
        (NOW, "daily", NOW + DAY),  # exactly due: one step
        (NOW - timedelta(hours=1), "daily", NOW + timedelta(hours=23)),  # keeps time of day
        (NOW - 3 * DAY - timedelta(hours=2), "daily", NOW + timedelta(hours=22)),  # worker down
        (NOW - timedelta(minutes=5), "weekly", NOW - timedelta(minutes=5) + 7 * DAY),
        (NOW - 15 * DAY, "weekly", NOW + 6 * DAY),
        (NOW + DAY, "daily", NOW + DAY),  # not due: unchanged
    ],
)
def test_advance(next_at, schedule, expected):
    moved = operations.advance(next_at, NOW, schedule)
    assert moved == expected
    assert moved > NOW
    # Always whole intervals from the old time.
    step = operations.SCHEDULE_INTERVALS[schedule]
    assert (moved - next_at) % step == timedelta(0)


def test_advance_rejects_off():
    with pytest.raises(KeyError):
        operations.advance(NOW, NOW, "off")


def _due(**kw):
    args = {
        "status": "verified",
        "role_arn": "arn:aws:iam::123456789012:role/DataShieldReadOnly",
        "schedule": "daily",
        "next_at": NOW - timedelta(minutes=1),
        "now": NOW,
        "has_active_job": False,
    }
    args.update(kw)
    return operations.is_due(**args)


def test_is_due():
    assert _due()
    assert _due(next_at=NOW)
    assert _due(schedule="weekly")
    assert not _due(next_at=NOW + timedelta(seconds=1))
    assert not _due(next_at=None)
    assert not _due(schedule="off")
    assert not _due(status="pending")
    assert not _due(status="disabled")
    assert not _due(status="failed")
    assert not _due(role_arn=None)
    assert not _due(has_active_job=True)


def test_scan_diff():
    diff = operations.scan_diff(
        open_before={"f1", "f2", "f3"},
        produced={"f2", "f3", "f4", "f5"},
        resolved_findings=1,
        active_assets_before={"a1", "a2"},
        seen_assets=["a1", "a3"],
        missing_assets=1,
    )
    assert diff == {"new_findings": 2, "resolved_findings": 1, "new_assets": 1, "missing_assets": 1}
    assert tuple(diff) == operations.DIFF_KEYS
    first = operations.scan_diff(
        open_before=set(),
        produced={"f1"},
        resolved_findings=0,
        active_assets_before=set(),
        seen_assets={"a1", "a2"},
        missing_assets=0,
    )
    assert first == {
        "new_findings": 1,
        "resolved_findings": 0,
        "new_assets": 2,
        "missing_assets": 0,
    }


def _cov(*pairs):
    return [{"permission": p, "status": s, "feature": "x"} for p, s in pairs]


def test_policy_version():
    assert operations.policy_version(None) == 1
    assert operations.policy_version([]) == 1
    v1 = _cov(("s3:ListAllMyBuckets", "ok"), ("iam:ListUsers", "ok"))
    assert operations.policy_version(v1) == 1
    assert operations.policy_version(v1 + _cov(("rds:DescribeDBInstances", "ok"))) == 2
    assert operations.policy_version(v1 + _cov(("kms:ListKeys", "partial"))) == 2
    assert (
        operations.policy_version(
            v1 + _cov(("rds:DescribeDBInstances", "ok"), ("kms:ListKeys", "denied"))
        )
        == 1
    )
    assert operations.policy_version(v1 + _cov(("kms:ListKeys", "not_tested"))) == 1
    assert operations.policy_version(["junk", {"permission": "kms:ListKeys"}]) == 1


def test_update_schema_takes_a_schedule():
    assert CloudAccountUpdate(scan_schedule="weekly").scan_schedule == "weekly"
    assert CloudAccountUpdate().scan_schedule is None
    for bad in ("hourly", "", "Daily"):
        with pytest.raises(ValidationError):
            CloudAccountUpdate(scan_schedule=bad)
    with pytest.raises(ValidationError):
        CloudAccountUpdate(next_scan_at="2027-01-01T00:00:00Z")


def test_scan_job_out_has_trigger_and_diff():
    class Job:
        id = "00000000-0000-4000-8000-000000000001"
        cloud_account_id = "00000000-0000-4000-8000-000000000002"
        status = "succeeded"
        created_at = NOW
        started_at = NOW
        finished_at = NOW
        progress = None
        summary = None
        error = None
        trigger = "schedule"
        diff = {"new_findings": 1, "resolved_findings": 0, "new_assets": 0, "missing_assets": 0}

    out = ScanJobOut.model_validate(Job())
    assert out.trigger == "schedule" and out.diff["new_findings"] == 1


# --------------------------------------------------------------- run_within_budget (scan lease)


def test_long_scan_finishes_and_is_kept_alive_by_heartbeats():
    """A scan that outlasts several heartbeat intervals still completes and is never
    reclaimed: the heartbeat fires while it runs, and the result comes back."""
    release = threading.Event()
    beats = []

    def work():
        assert release.wait(timeout=2), "work was not released in time"
        return {"buckets": 3}

    def heartbeat():
        beats.append(1)
        if len(beats) >= 3:  # let a few heartbeats pass, then let the scan finish
            release.set()
        return True  # the job is still ours, so reclaim never fires

    outcome = operations.run_within_budget(
        work, budget_seconds=2.0, heartbeat_seconds=0.02, heartbeat=heartbeat
    )
    assert outcome.status == "done"
    assert outcome.result == {"buckets": 3}
    assert len(beats) >= 3  # it was heartbeated while running (so it could not go stale)


def test_timed_out_scan_is_reported_cleanly_not_left_running():
    """A scan that never finishes within the budget ends as timed_out, so the worker can
    finish the job cleanly instead of running unbounded and being force-failed."""
    never = threading.Event()

    def work():
        never.wait(timeout=1)  # never released within the budget
        return "unused"

    outcome = operations.run_within_budget(
        work, budget_seconds=0.1, heartbeat_seconds=0.02, heartbeat=lambda: True
    )
    assert outcome.status == "timed_out"
    assert outcome.result is None
    never.set()  # let the abandoned worker thread exit


def test_lost_lease_stops_the_scan_so_two_workers_never_both_run():
    """When a heartbeat reports the job is no longer ours (reclaimed and taken over), the
    run stops with lost_lease: the worker writes nothing, so it does not collide with the
    worker that took over."""
    blocked = threading.Event()

    def work():
        blocked.wait(timeout=1)
        return "unused"

    outcome = operations.run_within_budget(
        work, budget_seconds=2.0, heartbeat_seconds=0.02, heartbeat=lambda: False
    )
    assert outcome.status == "lost_lease"
    assert outcome.result is None and outcome.error is None
    blocked.set()


def test_work_exception_is_surfaced_for_the_worker_to_sanitise():
    def work():
        raise RuntimeError("request id 42 arn:aws:iam::999999999999:role/x")

    outcome = operations.run_within_budget(
        work, budget_seconds=1.0, heartbeat_seconds=0.02, heartbeat=lambda: True
    )
    assert outcome.status == "error"
    assert isinstance(outcome.error, RuntimeError)
