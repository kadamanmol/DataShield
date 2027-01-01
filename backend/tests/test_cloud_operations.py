"""Wave 2 cloud operations on real PostgreSQL (docs/product/features/wave-2-contract.md,
"Backend (C2)"): scan schedules and the scheduler (schedule_scan_jobs() as the app role,
--schedule-once), scan triggers and diffs, the v2 ingest (effective reach edges, anyone /
other-account / service accessors, RDS, KMS and trail assets, findings on them), the v1 -> v2
switch, and the API additions (schedule, policy version, v2 setup, inventory databases / keys /
trails, richer reach, GET .../access).

The effective access engine and rules v2 are other tracks: most tests stand them in
(tests/unit/cloud/standins.py, on app.cloud.ingest._effective_reach / _evaluate_v2); the last
test runs the real ones when they are there."""

import copy
import inspect
import json
from datetime import datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.cloud import ingest as ingest_module
from app.cloud import worker
from app.cloud.aws import templates
from app.cloud.router import get_session_factory
from app.database.session import get_engine, get_sessionmaker
from tests.cloud_support import (
    SYNTH_ACCOUNT,
    add_member,
    base,
    connect,
    ingest_as_app,
    rows,
    scalar,
    synthetic_inventory,
)
from tests.unit.cloud import standins
from tests.unit.cloud.frozen import (
    CONDITION_VALUE,
    OPEN_KEY,
    PRIVATE_RECORDS,
    PUBLIC_DB,
    PUBLIC_SITE,
    TRAIL,
    inventory_v2,
)
from tests.unit.cloud.synthetic import load_build_account

WORKER = "test-ops-worker:1"
DAY = timedelta(days=1)


@pytest.fixture(autouse=True)
def quiet_queue_and_schedules(admin_engine):
    """The database is shared by the whole run: no other test's job may be claimed here, and
    no account this file made due may be scheduled by a later test."""

    def clear():
        with admin_engine.begin() as c:
            c.execute(
                text(
                    "UPDATE scan_jobs SET status = 'failed', locked_by = NULL "
                    "WHERE status IN ('queued', 'running')"
                )
            )
            c.execute(
                text("UPDATE cloud_accounts SET next_scan_at = NULL WHERE next_scan_at <= now()")
            )

    clear()
    yield
    clear()


@pytest.fixture
def org(client, make_account, make_org):
    owner = make_account("owner")
    return owner, make_org(owner, "Cloud Ops Co")["id"]


@pytest.fixture
def cloud(client, org):
    owner, org_id = org
    return owner, org_id, connect(client, owner, org_id)


@pytest.fixture
def v2(monkeypatch):
    """Stand in the effective access engine and rules v2. Returns the fake rules (its calls
    record the reach rows ingest handed over)."""
    rules = standins.FakeRules()
    engine_rows = standins.reach_rows()
    monkeypatch.setattr(ingest_module, "_effective_reach", lambda inventory: list(engine_rows))
    monkeypatch.setattr(ingest_module, "_evaluate_v2", rules)
    rules.engine_rows = engine_rows
    return rules


@pytest.fixture
def session_factory(client):
    app = client.app

    def install(factory):
        app.dependency_overrides[get_session_factory] = lambda: factory

    yield install
    app.dependency_overrides.pop(get_session_factory, None)


def accounts_url(org_id, *parts) -> str:
    return "/".join([f"{base(org_id)}/cloud-accounts", *[str(p) for p in parts]])


def ts(value) -> datetime:
    return value if isinstance(value, datetime) else datetime.fromisoformat(value)


def account_row(engine, account_id) -> dict:
    (row,) = rows(engine, "SELECT * FROM cloud_accounts WHERE id = :a", a=account_id)
    return dict(row)


def set_account(engine, account_id, **values) -> None:
    """Change an account past the API (as the superuser). Values are SQL expressions."""
    sets = ", ".join(f"{k} = {v}" for k, v in values.items())
    with engine.begin() as c:
        c.execute(text(f"UPDATE cloud_accounts SET {sets} WHERE id = :a"), {"a": account_id})  # noqa: S608


def jobs_of(engine, account_id) -> list[dict]:
    return [
        dict(r)
        for r in rows(
            engine,
            'SELECT id, status, "trigger", diff, summary FROM scan_jobs '
            "WHERE cloud_account_id = :a ORDER BY created_at",
            a=account_id,
        )
    ]


def scheduled_for(queued, account_id) -> list[worker.Scheduled]:
    return [s for s in queued if str(s.cloud_account_id) == str(account_id)]


def model(engine, account_id):
    """Everything stored for one cloud account (read as the superuser, past RLS). Accessors
    are the account's own plus every accessor one of its edges points at."""
    assets = rows(
        engine,
        "SELECT id, asset_type, external_key, display_path, state, attributes FROM assets "
        "WHERE source_id = :a ORDER BY external_key",
        a=account_id,
    )
    edges = rows(
        engine,
        "SELECT e.id, a.external_key AS principal, a.accessor_type, s.external_key AS bucket, "
        "e.can_read, e.can_write, e.evidence_kind, e.evidence, e.confidence, e.resolved_at "
        "FROM access_edges e JOIN accessors a ON a.id = e.accessor_id "
        "JOIN assets s ON s.id = e.asset_id WHERE s.source_id = :a ORDER BY principal, bucket",
        a=account_id,
    )
    accessors = rows(
        engine,
        "SELECT id, external_key, name, accessor_type, attributes FROM accessors "
        "WHERE source_id = :a ORDER BY external_key",
        a=account_id,
    )
    findings = rows(
        engine,
        "SELECT id, rule_id, severity, status, asset_id, accessor_id, details, dedup_key "
        "FROM findings WHERE details->>'cloud_account_id' = :a ORDER BY dedup_key",
        a=str(account_id),
    )
    return assets, accessors, edges, findings


# ---------------------------------------------------------------- schedules (API)


def test_schedule_defaults_and_patch(client, cloud, admin_engine, make_account):
    owner, org_id, acc = cloud
    assert acc["scan_schedule"] == "daily" and acc["next_scan_at"] is None
    assert acc["policy_version"] == 1
    url = accounts_url(org_id, acc["id"])

    r = client.patch(url, json={"scan_schedule": "weekly"}, headers=owner.headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["scan_schedule"] == "weekly"
    row = account_row(admin_engine, acc["id"])
    assert row["scan_schedule"] == "weekly"
    now = scalar(admin_engine, "SELECT now()")
    assert abs(ts(body["next_scan_at"]) - (now + 7 * DAY)) < timedelta(minutes=5)

    # The same schedule again changes nothing; 'off' clears the plan.
    before = body["next_scan_at"]
    assert (
        client.patch(url, json={"scan_schedule": "weekly"}, headers=owner.headers).json()[
            "next_scan_at"
        ]
        == before
    )
    off = client.patch(url, json={"scan_schedule": "off"}, headers=owner.headers).json()
    assert off["scan_schedule"] == "off" and off["next_scan_at"] is None
    daily = client.patch(url, json={"scan_schedule": "daily"}, headers=owner.headers).json()
    assert abs(ts(daily["next_scan_at"]) - (now + DAY)) < timedelta(minutes=5)

    for bad in ("hourly", "", None, 7):
        r = client.patch(url, json={"scan_schedule": bad}, headers=owner.headers)
        assert r.status_code == (200 if bad is None else 422), bad
    r = client.patch(url, json={"next_scan_at": "2030-01-01T00:00:00Z"}, headers=owner.headers)
    assert r.status_code == 422

    fields = [
        d["details"]["fields"]
        for d in rows(
            admin_engine,
            "SELECT details FROM audit_logs WHERE organization_id = :o "
            "AND action = 'cloud_account.updated' ORDER BY occurred_at",
            o=org_id,
        )
    ]
    assert fields.count(["scan_schedule"]) == 3  # weekly, off, daily; the repeat wrote nothing

    viewer = make_account("viewer")
    add_member(client, owner, org_id, viewer, "viewer")
    assert (
        client.patch(url, json={"scan_schedule": "off"}, headers=viewer.headers).status_code == 403
    )


def test_verify_plans_the_first_scheduled_scan(client, cloud, session_factory, admin_engine):
    owner, org_id, acc = cloud
    with load_build_account().synthetic_account() as sess:
        session_factory(lambda *_: sess)
        r = client.post(accounts_url(org_id, acc["id"], "verify"), headers=owner.headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "verified"
    assert abs(ts(body["next_scan_at"]) - (ts(body["last_verified_at"]) + DAY)) < timedelta(
        seconds=5
    )
    # A second verify keeps the plan.
    planned = body["next_scan_at"]
    with load_build_account().synthetic_account() as sess:
        session_factory(lambda *_: sess)
        again = client.post(accounts_url(org_id, acc["id"], "verify"), headers=owner.headers)
    assert again.json()["next_scan_at"] == planned


def test_policy_version_follows_the_coverage(client, cloud, admin_engine):
    owner, org_id, acc = cloud
    url = accounts_url(org_id, acc["id"])

    def with_coverage(entries):
        with admin_engine.begin() as c:
            c.execute(
                text("UPDATE cloud_accounts SET coverage = CAST(:c AS jsonb) WHERE id = :a"),
                {"c": json.dumps(entries), "a": acc["id"]},
            )
        return client.get(url, headers=owner.headers).json()["policy_version"]

    v1 = [{"permission": "s3:ListAllMyBuckets", "status": "ok", "feature": "x"}]
    assert with_coverage(v1) == 1
    granted = [{"permission": "rds:DescribeDBInstances", "status": "ok", "feature": "x"}]
    assert with_coverage(v1 + granted) == 2
    refused = [{"permission": "kms:ListKeys", "status": "denied", "feature": "x"}]
    assert with_coverage(v1 + granted + refused) == 1


def test_setup_shows_the_newest_role(client, cloud):
    _, _, acc = cloud
    actions = {
        a
        for st in acc["setup"]["permissions_policy"]["Statement"]
        for a in (st["Action"] if isinstance(st["Action"], list) else [st["Action"]])
    }
    assert "s3:GetBucketPolicy" in actions and "iam:ListRoles" in actions
    if "version" in inspect.signature(templates.permissions_policy).parameters:
        # The v2 collectors are merged: the setup is policy v2.
        assert {"rds:DescribeDBInstances", "kms:GetKeyPolicy", "cloudtrail:DescribeTrails"} <= (
            actions
        )
    assert acc["external_id"] in acc["setup"]["cloudformation_yaml"]


# ---------------------------------------------------------------- the scheduler


def test_scheduler_queues_due_accounts_only(client, org, admin_engine):
    owner, org_id = org
    due = connect(client, owner, org_id)
    weekly = connect(client, owner, org_id, aws_account="111122223333")
    not_due = connect(client, owner, org_id, aws_account="222233334444")
    off = connect(client, owner, org_id, aws_account="333344445555")
    pending = connect(client, owner, org_id, aws_account="444455556666")
    disabled = connect(client, owner, org_id, aws_account="555566667777")
    busy = connect(client, owner, org_id, aws_account="666677778888")

    past = "now() - interval '1 hour'"
    for a in (due, off, disabled, busy):
        set_account(admin_engine, a["id"], status="'verified'", next_scan_at=past)
    set_account(
        admin_engine, weekly["id"], status="'verified'", next_scan_at=past, scan_schedule="'weekly'"
    )
    set_account(
        admin_engine, not_due["id"], status="'verified'", next_scan_at="now() + interval '1 hour'"
    )
    set_account(admin_engine, off["id"], scan_schedule="'off'")
    set_account(admin_engine, pending["id"], next_scan_at=past)  # still 'pending'
    set_account(admin_engine, disabled["id"], status="'disabled'")
    # A manual scan is queued for `busy`: the scheduler leaves it alone.
    r = client.post(accounts_url(org_id, busy["id"], "scans"), headers=owner.headers)
    assert r.status_code == 202, r.text

    before = {a["id"]: account_row(admin_engine, a["id"])["next_scan_at"] for a in (due, weekly)}
    queued = worker.schedule(get_sessionmaker())
    mine = {str(s.cloud_account_id) for s in queued}
    assert {due["id"], weekly["id"]} <= mine
    assert not mine & {a["id"] for a in (not_due, off, pending, disabled, busy)}
    for s in scheduled_for(queued, due["id"]):
        assert str(s.organization_id) == org_id

    for a, step in ((due, DAY), (weekly, 7 * DAY)):
        (job,) = jobs_of(admin_engine, a["id"])
        assert job["status"] == "queued" and job["trigger"] == "schedule"
        assert job["diff"] is None and job["summary"] is None
        after = account_row(admin_engine, a["id"])["next_scan_at"]
        assert after - before[a["id"]] == step  # one whole step, time of day kept
    (manual,) = jobs_of(admin_engine, busy["id"])
    assert manual["trigger"] == "manual"

    # Seen through the API: the job's trigger, the account's next scan.
    listed = client.get(accounts_url(org_id, due["id"], "scans"), headers=owner.headers).json()
    assert [j["trigger"] for j in listed] == ["schedule"]
    one = client.get(accounts_url(org_id, due["id"]), headers=owner.headers).json()
    assert one["last_scan"]["trigger"] == "schedule" and one["next_scan_at"]

    # Called again at once: every due account has an active job now.
    again = worker.schedule(get_sessionmaker())
    assert not {str(s.cloud_account_id) for s in again} & {due["id"], weekly["id"]}
    # And a manual scan request for a scheduled account is refused while that job waits.
    r = client.post(accounts_url(org_id, due["id"], "scans"), headers=owner.headers)
    assert r.status_code == 409


def test_scheduler_catches_up_in_whole_intervals(client, cloud, admin_engine):
    _, _, acc = cloud
    set_account(
        admin_engine,
        acc["id"],
        status="'verified'",
        next_scan_at="now() - interval '3 days 2 hours'",
    )
    before = account_row(admin_engine, acc["id"])["next_scan_at"]
    assert scheduled_for(worker.schedule(get_sessionmaker()), acc["id"])
    after = account_row(admin_engine, acc["id"])["next_scan_at"]
    assert after - before == 4 * DAY  # the next whole day past now, not 3 scans in a row
    assert after > scalar(admin_engine, "SELECT now()")
    assert len(jobs_of(admin_engine, acc["id"])) == 1


def test_scheduler_skips_a_locked_account(client, cloud, admin_engine):
    """A scan request holds the account's row lock: the scheduler skips it, it does not wait
    (and it never gives the account a second active job)."""
    _, org_id, acc = cloud
    set_account(
        admin_engine, acc["id"], status="'verified'", next_scan_at="now() - interval '1 minute'"
    )
    with Session(get_engine()) as holder:
        holder.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": org_id})
        holder.execute(
            text("SELECT id FROM cloud_accounts WHERE id = :a FOR UPDATE"), {"a": acc["id"]}
        ).all()
        assert not scheduled_for(worker.schedule(get_sessionmaker()), acc["id"])
        holder.rollback()
    assert scheduled_for(worker.schedule(get_sessionmaker()), acc["id"])


def test_app_role_reaches_accounts_only_through_the_function(app_engine, cloud, admin_engine):
    _, _, acc = cloud
    set_account(
        admin_engine, acc["id"], status="'verified'", next_scan_at="now() - interval '1 minute'"
    )
    with app_engine.begin() as c:
        assert c.execute(text("SELECT count(*) FROM cloud_accounts")).scalar() == 0
        assert (
            c.execute(text("UPDATE cloud_accounts SET next_scan_at = now() RETURNING id")).first()
            is None
        )
        queued = c.execute(text("SELECT * FROM schedule_scan_jobs(100)")).mappings().all()
    assert [str(q["account_id"]) for q in queued if str(q["account_id"]) == acc["id"]] == [
        acc["id"]
    ]
    assert set(queued[0]) == {"job_id", "org_id", "account_id"}


def test_schedule_once_command(client, cloud, admin_engine):
    _, _, acc = cloud
    set_account(
        admin_engine, acc["id"], status="'verified'", next_scan_at="now() - interval '1 minute'"
    )
    assert worker.main(["--schedule-once"]) == 0
    (job,) = jobs_of(admin_engine, acc["id"])
    assert job["trigger"] == "schedule" and job["status"] == "queued"


def test_a_scheduled_job_runs_like_a_manual_one(client, cloud, admin_engine):
    owner, org_id, acc = cloud
    set_account(
        admin_engine, acc["id"], status="'verified'", next_scan_at="now() - interval '1 minute'"
    )
    (scheduled,) = scheduled_for(worker.schedule(get_sessionmaker()), acc["id"])

    def scan_fn(session, account_id):
        return synthetic_inventory()

    job_id = worker.run_once(worker_id=WORKER, session_factory=lambda *_: None, scan_fn=scan_fn)
    assert job_id == scheduled.job_id
    done = client.get(f"{base(org_id)}/scans/{job_id}", headers=owner.headers).json()
    assert done["status"] == "succeeded" and done["trigger"] == "schedule"
    assert done["diff"] == {
        "new_findings": 18,
        "resolved_findings": 0,
        "new_assets": 5,
        "missing_assets": 0,
    }


# ---------------------------------------------------------------- diffs (v1 path)


def test_v1_scans_write_a_diff(client, cloud, app_engine):
    _, org_id, acc = cloud
    first = ingest_as_app(app_engine, org_id, acc["id"], synthetic_inventory())
    assert first.schema_version == 1
    assert first.diff == {
        "new_findings": 18,
        "resolved_findings": 0,
        "new_assets": 5,
        "missing_assets": 0,
    }
    same = ingest_as_app(app_engine, org_id, acc["id"], synthetic_inventory())
    assert same.diff == dict.fromkeys(same.diff, 0)

    removed = synthetic_inventory()
    arn = "arn:aws:s3:::ds-synth-open-config"
    removed["buckets"] = [b for b in removed["buckets"] if b["arn"] != arn]
    removed["reach"] = [r for r in removed["reach"] if r["bucket_arn"] != arn]
    gone = ingest_as_app(app_engine, org_id, acc["id"], removed)
    assert gone.diff == {
        "new_findings": 0,
        "resolved_findings": 3,
        "new_assets": 0,
        "missing_assets": 1,
    }
    back = ingest_as_app(app_engine, org_id, acc["id"], synthetic_inventory())
    assert back.diff == {
        "new_findings": 3,
        "resolved_findings": 0,
        "new_assets": 1,
        "missing_assets": 0,
    }


def test_worker_stores_the_diff(client, cloud):
    owner, org_id, acc = cloud
    r = client.post(accounts_url(org_id, acc["id"], "scans"), headers=owner.headers)
    job_id = r.json()["id"]
    assert r.json()["trigger"] == "manual" and r.json()["diff"] is None
    worker.run_once(
        worker_id=WORKER, session_factory=lambda *_: None, scan_fn=lambda *_: synthetic_inventory()
    )
    done = client.get(f"{base(org_id)}/scans/{job_id}", headers=owner.headers).json()
    assert done["diff"]["new_findings"] == 18 and done["diff"]["new_assets"] == 5


# ---------------------------------------------------------------- ingest v2


def test_v2_ingest_stores_resources_principals_edges_and_findings(
    cloud, app_engine, admin_engine, v2
):
    _, org_id, acc = cloud
    result = ingest_as_app(app_engine, org_id, acc["id"], inventory_v2())
    assets, accessors, edges, findings = model(admin_engine, acc["id"])

    # The rules got the engine's rows, as the engine returned them.
    assert v2.calls == [v2.engine_rows]
    assert result.schema_version == 2 and not result.partial

    types = [a["asset_type"] for a in assets]
    assert sorted(types) == sorted(
        ["s3_bucket"] * 5 + ["rds_instance"] * 2 + ["kms_key"] * 3 + ["cloudtrail_trail"]
    )
    by_key = {a["external_key"]: a for a in assets}
    assert by_key[PUBLIC_DB]["display_path"] == "ds-synth-public-db"
    assert by_key[PUBLIC_DB]["attributes"]["publicly_accessible"] is True
    key = by_key[OPEN_KEY]["attributes"]
    assert "policy" not in key and key["policy_summary"]["has_conditions"] is True
    assert by_key[TRAIL]["attributes"]["region"] == "us-east-1"
    site = by_key[PUBLIC_SITE]["attributes"]
    assert site["policy"]["Statement"][0]["Principal"] == "*" and site["policy_read"] is True

    kinds = {a["external_key"]: a["accessor_type"] for a in accessors}
    assert kinds[f"*@{acc['id']}"] == "aws_anyone"
    assert kinds[standins.PARTNER_ROOT] == "aws_external_account"
    assert kinds[f"{standins.LOG_SERVICE}@{acc['id']}"] == "aws_service"
    assert sum(1 for t in kinds.values() if t in ("aws_iam_user", "aws_iam_role")) == 9
    auditor = next(a for a in accessors if a["name"] == "ds-synth-auditor")
    assert auditor["attributes"]["permissions_boundary_name"] == "ds-synth-no-s3"

    assert len(edges) == 6
    for e in edges:
        assert e["evidence_kind"] == "aws_effective_access" and e["resolved_at"] is None
        assert {"via", "limits", "decision", "policy_keys", "principal_kind"} <= set(e["evidence"])
    pairs = {(e["principal"], e["bucket"]): e for e in edges}
    anyone = pairs[(f"*@{acc['id']}", PUBLIC_SITE)]
    assert anyone["accessor_type"] == "aws_anyone" and anyone["can_read"]
    assert anyone["confidence"] == "effective" and anyone["evidence"]["decision"] == "allowed"
    partner = pairs[(standins.PARTNER_ROOT, PRIVATE_RECORDS)]
    assert partner["confidence"] == "inferred" and partner["evidence"]["decision"] == "conditional"
    assert partner["evidence"]["limits"]["kms"] == "unknown"
    merged = pairs[(standins.ANALYST, "arn:aws:s3:::ds-synth-open-config")]
    assert merged["can_read"] and merged["can_write"] and merged["evidence"]["paths"] == 2

    assert len(findings) == result.findings == 7
    asset_of = {a["id"]: a["external_key"] for a in assets}
    accessor_of = {a["id"]: a["external_key"] for a in accessors}
    for f in findings:
        subject = f["details"]["subject_arn"]
        if f["details"]["subject_kind"] == "account":
            assert f["asset_id"] is None and f["accessor_id"] is None
        elif f["details"]["subject_kind"] == "user":
            assert accessor_of[f["accessor_id"]] == subject and f["asset_id"] is None
        else:  # bucket, database, key, trail
            assert asset_of[f["asset_id"]] == subject and f["accessor_id"] is None
    assert result.summary == {
        "buckets": 5,
        "users": 2,
        "roles": 7,
        "databases": 2,
        "keys": 3,
        "trails": 1,
        "findings": {"high": 5, "medium": 1, "low": 1},
    }
    assert result.diff == {
        "new_findings": 7,
        "resolved_findings": 0,
        "new_assets": 11,
        "missing_assets": 0,
    }

    # No condition value, full key id or secret anywhere.
    stored = json.dumps(model(admin_engine, acc["id"]), default=str)
    assert CONDITION_VALUE not in stored
    for word in ("SecretAccessKey", "SessionToken"):
        assert word not in stored


def test_v2_rescan_resolves_reopens_and_reconciles(cloud, app_engine, admin_engine, v2):
    _, org_id, acc = cloud
    ingest_as_app(app_engine, org_id, acc["id"], inventory_v2())
    before = model(admin_engine, acc["id"])

    same = ingest_as_app(app_engine, org_id, acc["id"], inventory_v2())
    assert same.diff == dict.fromkeys(same.diff, 0) and same.resolved_edges == 0
    after = model(admin_engine, acc["id"])
    for old, new in zip(before, after, strict=True):
        assert [r["id"] for r in old] == [r["id"] for r in new]

    # The public database is deleted: its asset goes missing and its finding resolves.
    removed = inventory_v2()
    removed["rds_instances"] = [d for d in removed["rds_instances"] if d["arn"] != PUBLIC_DB]
    v2.drop = {"AWS-RDS-001"}
    gone = ingest_as_app(app_engine, org_id, acc["id"], removed)
    assert gone.diff == {
        "new_findings": 0,
        "resolved_findings": 1,
        "new_assets": 0,
        "missing_assets": 1,
    }
    assets, _, _, findings = model(admin_engine, acc["id"])
    assert {a["external_key"]: a["state"] for a in assets}[PUBLIC_DB] == "missing"
    (resolved,) = [f for f in findings if f["status"] == "resolved"]
    assert resolved["rule_id"] == "AWS-RDS-001"

    # It comes back: active again, the same finding reopens.
    v2.drop = set()
    back = ingest_as_app(app_engine, org_id, acc["id"], inventory_v2())
    assert back.diff["new_findings"] == 1 and back.diff["new_assets"] == 1
    _, _, _, findings = model(admin_engine, acc["id"])
    assert {f["status"] for f in findings} == {"open"}
    assert next(f for f in findings if f["id"] == resolved["id"])["status"] == "open"


def test_v2_partial_scan_marks_nothing_missing(cloud, app_engine, admin_engine, v2):
    _, org_id, acc = cloud
    ingest_as_app(app_engine, org_id, acc["id"], inventory_v2())
    partial = inventory_v2()
    partial["partial"] = True
    partial["rds_instances"] = []
    partial["kms_keys"] = []
    v2.drop = {"AWS-RDS-001", "AWS-KMS-002"}
    v2.unknowns = []
    result = ingest_as_app(app_engine, org_id, acc["id"], partial)
    assert result.partial and result.missing_assets == 0 and result.resolved_edges == 0
    # Their subjects were not read this time: their findings stay open.
    assert result.resolved_findings == 0
    assets, _, edges, findings = model(admin_engine, acc["id"])
    assert {a["state"] for a in assets} == {"active"}
    assert {f["status"] for f in findings} == {"open"}
    assert {e["resolved_at"] for e in edges} == {None}


def test_v1_then_v2_retires_the_v1_edges(cloud, app_engine, admin_engine, v2):
    _, org_id, acc = cloud
    ingest_as_app(app_engine, org_id, acc["id"], synthetic_inventory())
    _, _, edges, _ = model(admin_engine, acc["id"])
    assert len(edges) == 21 and {e["evidence_kind"] for e in edges} == {"iam_identity_policy"}

    result = ingest_as_app(app_engine, org_id, acc["id"], inventory_v2())
    assert result.resolved_edges == 21
    _, _, edges, findings = model(admin_engine, acc["id"])
    open_edges = [e for e in edges if e["resolved_at"] is None]
    assert len(open_edges) == 6
    assert {e["evidence_kind"] for e in open_edges} == {"aws_effective_access"}
    # Only what rules v2 produced stays open (a complete scan).
    produced = {standins.finding(*f).rule_id for f in standins.FINDINGS}
    assert {f["rule_id"] for f in findings if f["status"] == "open"} == produced


# ---------------------------------------------------------------- API reads (v2)


def test_v2_inventory_shape(client, cloud, app_engine, v2):
    owner, org_id, acc = cloud
    ingest_as_app(app_engine, org_id, acc["id"], inventory_v2())
    r = client.get(accounts_url(org_id, acc["id"], "inventory"), headers=owner.headers)
    assert r.status_code == 200, r.text
    inv = r.json()
    assert inv["counts"] == {
        "buckets": 5,
        "identities": 9,
        "findings": {"high": 5, "medium": 1, "low": 1},
        "databases": 2,
        "keys": 3,
        "trails": 1,
    }
    for section in ("databases", "keys", "trails"):
        for item in inv[section]:
            assert set(item) == {"id", "name", "arn", "region", "attributes", "open_findings"}
            assert item["region"]
    dbs = {d["arn"]: d for d in inv["databases"]}
    assert dbs[PUBLIC_DB]["open_findings"] == {"high": 1, "medium": 0, "low": 0}
    assert dbs[PUBLIC_DB]["name"] == "ds-synth-public-db"
    keys = {k["arn"]: k for k in inv["keys"]}
    assert keys[OPEN_KEY]["name"] == "alias/app" and "policy" not in keys[OPEN_KEY]["attributes"]
    assert keys[OPEN_KEY]["open_findings"]["high"] == 1
    (trail,) = inv["trails"]
    assert trail["arn"] == TRAIL and trail["open_findings"]["low"] == 1

    buckets = {b["arn"]: b for b in inv["buckets"]}
    site = {r["principal_kind"]: r for r in buckets[PUBLIC_SITE]["reachable_by"]}
    assert set(site) == {"anyone", "user"}
    assert site["anyone"]["type"] == "aws_anyone" and site["anyone"]["name"] == "Anyone"
    assert site["anyone"]["principal_arn"] == "*" and site["anyone"]["via"] == ["bucket_policy"]
    assert site["anyone"]["decision"] == "allowed" and site["anyone"]["confidence"] == "effective"
    assert site["anyone"]["conditional"] is False
    records = {r["principal_kind"]: r for r in buckets[PRIVATE_RECORDS]["reachable_by"]}
    assert set(records) == {"external_account", "role"}
    partner = records["external_account"]
    assert partner["name"] == "AWS account 210987654321" and partner["conditional"] is True
    assert partner["limits"] == {"boundary": "none", "scp": "not_available", "kms": "unknown"}
    logs = buckets["arn:aws:s3:::ds-synth-access-logs"]["reachable_by"]
    assert [(r["principal_kind"], r["can_read"], r["can_write"]) for r in logs] == [
        ("aws_service", False, True)
    ]
    identities = {i["name"]: i for i in inv["identities"]}
    assert identities["ds-synth-analyst"]["can_reach_buckets"] == 1
    assert identities["ds-synth-admin"]["can_reach_buckets"] == 1
    assert identities["ds-synth-data-pipeline"]["can_reach_buckets"] == 1
    assert CONDITION_VALUE not in r.text


def test_bucket_access_endpoint(client, cloud, app_engine, make_account, make_org, v2):
    owner, org_id, acc = cloud
    url = accounts_url(org_id, acc["id"], "access")
    assert client.get(url, headers=owner.headers).status_code == 422  # bucket_arn is required
    missing = client.get(url, params={"bucket_arn": PUBLIC_SITE}, headers=owner.headers)
    assert missing.status_code == 404  # not scanned yet

    ingest_as_app(app_engine, org_id, acc["id"], inventory_v2())
    r = client.get(url, params={"bucket_arn": PRIVATE_RECORDS}, headers=owner.headers)
    assert r.status_code == 200, r.text
    access = r.json()
    assert [a["principal_kind"] for a in access] == ["external_account", "role"]
    partner, pipeline = access
    assert set(partner) == {
        "accessor_id",
        "name",
        "principal_arn",
        "principal_kind",
        "bucket_arn",
        "can_read",
        "can_write",
        "decision",
        "via",
        "policy_keys",
        "limits",
        "confidence",
    }
    assert partner["principal_arn"] == standins.PARTNER_ROOT
    assert partner["bucket_arn"] == PRIVATE_RECORDS
    assert partner["decision"] == "conditional" and partner["confidence"] == "inferred"
    assert pipeline["principal_arn"] == standins.PIPELINE
    assert pipeline["can_read"] and pipeline["can_write"]
    assert pipeline["decision"] == "allowed" and pipeline["via"] == ["identity_policy"]
    assert pipeline["policy_keys"] == ["role/ds-synth-data-pipeline/s3-all"]

    site = client.get(url, params={"bucket_arn": PUBLIC_SITE}, headers=owner.headers).json()
    assert [a["principal_kind"] for a in site] == ["anyone", "user"]

    # A bucket of no account of this organization, and another tenant asking.
    nope = client.get(
        url, params={"bucket_arn": "arn:aws:s3:::someone-else"}, headers=owner.headers
    )
    assert nope.status_code == 404
    other = make_account("other")
    other_org = make_org(other, "Other Ops Co")["id"]
    r = client.get(
        accounts_url(other_org, acc["id"], "access"),
        params={"bucket_arn": PRIVATE_RECORDS},
        headers=other.headers,
    )
    assert r.status_code == 404
    assert client.get(url, params={"bucket_arn": PRIVATE_RECORDS}).status_code == 401


def test_bucket_access_reads_v1_edges(client, cloud, app_engine):
    owner, org_id, acc = cloud
    ingest_as_app(app_engine, org_id, acc["id"], synthetic_inventory())
    r = client.get(
        accounts_url(org_id, acc["id"], "access"),
        params={"bucket_arn": "arn:aws:s3:::ds-synth-open-config"},
        headers=owner.headers,
    )
    assert r.status_code == 200, r.text
    rows_ = r.json()
    assert rows_
    for row in rows_:
        assert row["via"] == ["identity_policy"] and row["confidence"] == "inferred"
        assert row["principal_kind"] in ("user", "role")
        assert row["principal_arn"].startswith(f"arn:aws:iam::{SYNTH_ACCOUNT}:")


# ---------------------------------------------------------------- the real engine and rules


def test_real_engine_and_rules_v2_on_the_v2_fixture(cloud, app_engine, admin_engine):
    """Runs only once the effective access engine and rules v2 are merged: the contract's
    promises on the v2 fixture, through ingest."""
    pytest.importorskip("app.cloud.access")
    from app.rules import cloud_aws

    if "reach" not in inspect.signature(cloud_aws.evaluate_all).parameters:
        pytest.skip("rules v2 (evaluate_all(..., reach=)) not merged yet")
    _, org_id, acc = cloud
    result = ingest_as_app(app_engine, org_id, acc["id"], copy.deepcopy(inventory_v2()))
    assert result.schema_version == 2
    _, _, edges, findings = model(admin_engine, acc["id"])
    assert edges and {e["evidence_kind"] for e in edges} == {"aws_effective_access"}
    anyone = [e for e in edges if e["accessor_type"] == "aws_anyone" and e["bucket"] == PUBLIC_SITE]
    assert anyone and anyone[0]["can_read"]

    on = {(f["rule_id"], f["details"]["subject_arn"]) for f in findings}
    assert ("AWS-RDS-001", PUBLIC_DB) in on
    assert ("AWS-KMS-002", OPEN_KEY) in on
    assert ("AWS-ACCESS-001", PUBLIC_SITE) in on
    assert ("AWS-S3-001", PUBLIC_SITE) not in on  # replaced by the stronger proof
    assert CONDITION_VALUE not in json.dumps(model(admin_engine, acc["id"]), default=str)
