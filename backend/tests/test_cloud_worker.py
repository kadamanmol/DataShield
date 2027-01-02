"""The scan worker (app.cloud.worker) on real PostgreSQL: claiming through claim_scan_job()
as the app role, FOR UPDATE SKIP LOCKED, re-queueing stuck jobs with an attempt limit, the
job's summary and sanitised errors, and one end-to-end scan of the moto synthetic account."""

import copy
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.cloud import worker
from app.cloud.aws import AccountMismatchError, AwsAccessError
from app.cloud.aws import scan as aws_scan
from app.database.session import get_engine, get_sessionmaker
from tests.cloud_support import (
    ROLE_ARN,
    SYNTH_ACCOUNT,
    base,
    connect,
    rows,
    scalar,
    synthetic_inventory,
)
from tests.unit.cloud.synthetic import load_build_account

WORKER = "test-worker:1"


@pytest.fixture(autouse=True)
def empty_queue(admin_engine):
    """The database is shared by the whole run: no other test's job may be claimed here."""

    def clear():
        with admin_engine.begin() as c:
            c.execute(
                text(
                    "UPDATE scan_jobs SET status = 'failed', locked_by = NULL "
                    "WHERE status IN ('queued', 'running')"
                )
            )

    clear()
    yield
    clear()


@pytest.fixture
def cloud(client, make_account, make_org):
    owner = make_account("owner")
    org_id = make_org(owner, "Cloud Worker Co")["id"]
    account = connect(client, owner, org_id)
    return owner, org_id, account


def queue(client, owner, org_id, account_id) -> str:
    r = client.post(f"{base(org_id)}/cloud-accounts/{account_id}/scans", headers=owner.headers)
    assert r.status_code == 202, r.text
    return r.json()["id"]


def job(client, owner, org_id, job_id) -> dict:
    r = client.get(f"{base(org_id)}/scans/{job_id}", headers=owner.headers)
    assert r.status_code == 200, r.text
    return r.json()


def fake_scan(inventory):
    calls = []

    def scan_fn(session, account_id):
        calls.append((session, account_id))
        return copy.deepcopy(inventory)

    return scan_fn, calls


def test_empty_queue_claims_nothing():
    assert worker.run_once(worker_id=WORKER) is None


def test_run_once_scans_stores_and_summarises(client, cloud, admin_engine):
    owner, org_id, account = cloud
    job_id = queue(client, owner, org_id, account["id"])
    sessions = []
    marker = object()

    def factory(role_arn, external_id):
        sessions.append((role_arn, external_id))
        return marker

    scan_fn, calls = fake_scan(synthetic_inventory())
    assert worker.run_once(worker_id=WORKER, session_factory=factory, scan_fn=scan_fn) == uuid.UUID(
        job_id
    )
    assert sessions == [(ROLE_ARN, account["external_id"])]
    assert calls == [(marker, "123456789012")]

    done = job(client, owner, org_id, job_id)
    assert done["status"] == "succeeded" and done["error"] is None
    assert done["summary"] == {
        "buckets": 5,
        "users": 2,
        "roles": 7,
        "findings": {"high": 6, "medium": 4, "low": 8},
    }
    assert done["progress"]["stage"] == "done"
    assert done["started_at"] and done["finished_at"]
    (stored,) = rows(admin_engine, "SELECT * FROM scan_jobs WHERE id = :j", j=job_id)
    assert stored["attempts"] == 1 and stored["locked_by"] is None
    assert stored["scanner_version"] == "aws-scanner/1.0.0"
    assert (
        scalar(
            admin_engine,
            "SELECT count(*) FROM findings WHERE details->>'cloud_account_id' = :a",
            a=account["id"],
        )
        == 18
    )
    # The account now carries the scan's coverage, and the page shows the result.
    acc = client.get(f"{base(org_id)}/cloud-accounts/{account['id']}", headers=owner.headers)
    assert acc.json()["last_scan"]["id"] == job_id and acc.json()["coverage"]
    inv = client.get(
        f"{base(org_id)}/cloud-accounts/{account['id']}/inventory", headers=owner.headers
    ).json()
    assert inv["counts"]["identities"] == 9 and inv["counts"]["buckets"] == 5

    # A second scan of the same account: same findings, still 18 rows.
    job2 = queue(client, owner, org_id, account["id"])
    worker.run_once(
        worker_id=WORKER, session_factory=factory, scan_fn=fake_scan(synthetic_inventory())[0]
    )
    assert job(client, owner, org_id, job2)["status"] == "succeeded"
    assert (
        scalar(
            admin_engine,
            "SELECT count(*) FROM findings WHERE details->>'cloud_account_id' = :a",
            a=account["id"],
        )
        == 18
    )


def test_partial_inventory_gives_a_partial_job(client, cloud):
    owner, org_id, account = cloud
    job_id = queue(client, owner, org_id, account["id"])
    inv = synthetic_inventory()
    inv["partial"] = True
    inv["errors"] = [{"service": "s3", "operation": "GetBucketTagging", "code": "AccessDenied"}]
    worker.run_once(worker_id=WORKER, session_factory=lambda *_: None, scan_fn=fake_scan(inv)[0])
    assert job(client, owner, org_id, job_id)["status"] == "partial"


@pytest.mark.parametrize(
    ("raised", "error"),
    [
        (AwsAccessError("AssumeRole", "AccessDenied"), "AssumeRole: AccessDenied"),
        (AccountMismatchError("123456789012", "999999999999"), "account_mismatch"),
        (RuntimeError("request id 42 arn:aws:iam::999999999999:role/x"), "internal_error"),
    ],
)
def test_failures_store_a_sanitised_error(client, cloud, raised, error):
    owner, org_id, account = cloud
    job_id = queue(client, owner, org_id, account["id"])

    def scan_fn(session, account_id):
        raise raised

    worker.run_once(worker_id=WORKER, session_factory=lambda *_: None, scan_fn=scan_fn)
    failed = job(client, owner, org_id, job_id)
    assert failed["status"] == "failed" and failed["error"] == error
    assert "999999999999" not in str(failed)
    # The account is free for the next scan.
    queue(client, owner, org_id, account["id"])


def test_disabled_account_fails_without_calling_aws(client, cloud, admin_engine):
    owner, org_id, account = cloud
    job_id = queue(client, owner, org_id, account["id"])
    with admin_engine.begin() as c:
        c.execute(
            text("UPDATE cloud_accounts SET status = 'disabled' WHERE id = :a"),
            {"a": account["id"]},
        )

    def never(*_):
        raise AssertionError("no AWS call for a disabled account")

    worker.run_once(worker_id=WORKER, session_factory=never, scan_fn=never)
    assert job(client, owner, org_id, job_id)["error"] == "account_disabled"


def test_claim_skips_locked_jobs_and_takes_the_oldest(client, cloud, make_account, make_org):
    owner, org_id, account = cloud
    other = make_account("other")
    other_org = make_org(other, "Other Worker Co")["id"]
    other_acc = connect(client, other, other_org)
    first = queue(client, owner, org_id, account["id"])
    second = queue(client, other, other_org, other_acc["id"])

    maker = get_sessionmaker()
    # Another worker holds the oldest job's row lock: this one skips it, it does not wait.
    with Session(get_engine()) as holder:
        holder.execute(text("SELECT claim_scan_job('holder', 1800, 3)")).all()  # claims `first`
        claimed = worker.claim(maker, WORKER)
        assert claimed is not None and str(claimed.job_id) == second
        assert str(claimed.organization_id) == other_org
        holder.rollback()  # `first` goes back to queued
    claimed = worker.claim(maker, WORKER)
    assert claimed is not None and str(claimed.job_id) == first
    assert worker.claim(maker, WORKER) is None


def test_stuck_jobs_are_requeued_then_failed(client, cloud, admin_engine):
    owner, org_id, account = cloud
    job_id = queue(client, owner, org_id, account["id"])
    maker = get_sessionmaker()

    def stall():
        with admin_engine.begin() as c:
            c.execute(
                text(
                    "UPDATE scan_jobs SET locked_at = now() - interval '31 minutes' WHERE id = :j"
                ),
                {"j": job_id},
            )

    claimed = worker.claim(maker, "dead-worker")
    assert str(claimed.job_id) == job_id
    # Not stale yet: nobody else may take it.
    assert worker.claim(maker, WORKER) is None
    for attempt in (2, 3):
        stall()
        claimed = worker.claim(maker, f"worker-{attempt}")
        assert claimed is not None and str(claimed.job_id) == job_id
        (row,) = rows(admin_engine, "SELECT * FROM scan_jobs WHERE id = :j", j=job_id)
        assert row["attempts"] == attempt and row["locked_by"] == f"worker-{attempt}"
    stall()
    assert worker.claim(maker, WORKER) is None  # third attempt used up: failed, not re-queued
    failed = job(client, owner, org_id, job_id)
    assert failed["status"] == "failed" and failed["error"] == "worker_timeout"


def test_a_taken_over_job_keeps_the_new_workers_result(client, cloud, admin_engine):
    owner, org_id, account = cloud
    job_id = queue(client, owner, org_id, account["id"])
    maker = get_sessionmaker()
    claimed = worker.claim(maker, "slow-worker")
    # Meanwhile the job was re-queued and claimed again (attempt 2).
    with admin_engine.begin() as c:
        c.execute(
            text("UPDATE scan_jobs SET locked_by = 'fast-worker', attempts = 2 WHERE id = :j"),
            {"j": job_id},
        )
    status = worker.process(
        maker,
        claimed,
        "slow-worker",
        session_factory=lambda *_: None,
        scan_fn=fake_scan(synthetic_inventory())[0],
    )
    assert status == "taken_over"
    (row,) = rows(admin_engine, "SELECT * FROM scan_jobs WHERE id = :j", j=job_id)
    assert row["status"] == "running" and row["locked_by"] == "fast-worker"
    assert (
        scalar(
            admin_engine,
            "SELECT count(*) FROM findings WHERE details->>'cloud_account_id' = :a",
            a=account["id"],
        )
        == 0
    )


def test_end_to_end_with_the_moto_account(client, cloud):
    """The live scanner on the moto account, whatever inventory schema it produces now (v1
    before wave 2, v2 after): the job succeeds and its summary counts what the scan read."""
    owner, org_id, account = cloud
    job_id = queue(client, owner, org_id, account["id"])
    with load_build_account().synthetic_account() as sess:
        worker.run_once(worker_id=WORKER, session_factory=lambda *_: sess)
        scanned = aws_scan(sess, SYNTH_ACCOUNT)
    done = job(client, owner, org_id, job_id)
    assert done["status"] == "succeeded", done
    for kind in ("buckets", "users", "roles"):
        assert done["summary"][kind] == len(scanned[kind]), kind
    assert done["trigger"] == "manual"
    assert set(done["diff"]) == {
        "new_findings",
        "resolved_findings",
        "new_assets",
        "missing_assets",
    }


@pytest.mark.parametrize("function", ["claim_scan_job", "schedule_scan_jobs"])
def test_scan_functions_search_temporary_tables_last(admin_engine, function):
    with admin_engine.connect() as c:
        config = c.execute(
            text("SELECT proconfig FROM pg_proc WHERE proname = :f"), {"f": function}
        ).scalar_one()
    assert config == ["search_path=pg_catalog, public, pg_temp"]


def test_a_callers_temporary_tables_are_not_used(client, cloud, admin_engine):
    """The app role can not feed the owner's functions a fake queue or fake accounts."""
    owner, org_id, account = cloud
    account_id = account["id"]
    job_id = queue(client, owner, org_id, account_id)
    with get_engine().connect() as c:
        c.execute(text("CREATE TEMP TABLE scan_jobs (LIKE public.scan_jobs) ON COMMIT DROP"))
        claimed = c.execute(text("SELECT job_id FROM claim_scan_job('w', 300, 3)")).scalars().all()
        c.rollback()
    assert [str(j) for j in claimed] == [job_id]

    with admin_engine.begin() as c:
        c.execute(text("UPDATE scan_jobs SET status = 'failed' WHERE id = :j"), {"j": job_id})
        c.execute(
            text(
                "UPDATE cloud_accounts SET status = 'verified', "
                "next_scan_at = now() - interval '1 hour' WHERE id = :a"
            ),
            {"a": account_id},
        )
    with get_engine().connect() as c:
        c.execute(
            text("CREATE TEMP TABLE cloud_accounts (LIKE public.cloud_accounts) ON COMMIT DROP")
        )
        due = c.execute(text("SELECT account_id FROM schedule_scan_jobs(100)")).scalars().all()
        c.rollback()
    assert account_id in [str(a) for a in due]
