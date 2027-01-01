"""app.cloud.ingest on real PostgreSQL, as the app role under the organization's RLS context:
the synthetic account's inventory lands as the answer sheet says, a repeated scan changes
nothing but last_seen_at, findings resolve and reopen, and reconciliation only follows
complete scans."""

import json
import re

import pytest
from sqlalchemy import text

from tests.cloud_support import (
    answer_sheet,
    connect,
    ingest_as_app,
    rows,
    scalar,
    synthetic_inventory,
)

FULL_KEY = re.compile(r"(AKIA|ASIA)[A-Z0-9]{16}")


@pytest.fixture
def cloud(client, make_account, make_org):
    owner = make_account("owner")
    org_id = make_org(owner, "Cloud Ingest Co")["id"]
    account = connect(client, owner, org_id)
    return owner, org_id, account["id"]


def model(engine, account_id):
    """Everything stored for one cloud account (read as the superuser, past RLS)."""
    assets = rows(
        engine,
        "SELECT id, external_key, display_path, state, attributes, last_seen_at FROM assets "
        "WHERE source_id = :a ORDER BY external_key",
        a=account_id,
    )
    accessors = rows(
        engine,
        "SELECT id, external_key, name, accessor_type, product, can_send_out, attributes, "
        "last_seen_at FROM accessors WHERE source_id = :a ORDER BY external_key",
        a=account_id,
    )
    edges = rows(
        engine,
        "SELECT e.id, a.external_key AS principal, s.external_key AS bucket, e.can_read, "
        "e.can_write, e.can_send_out, e.evidence_kind, e.evidence, e.confidence, e.resolved_at "
        "FROM access_edges e JOIN accessors a ON a.id = e.accessor_id "
        "JOIN assets s ON s.id = e.asset_id WHERE a.source_id = :a ORDER BY principal, bucket",
        a=account_id,
    )
    findings = rows(
        engine,
        "SELECT id, rule_id, rule_version, severity, status, asset_id, accessor_id, details, "
        "dedup_key, first_seen_at, last_seen_at, resolved_at FROM findings "
        "WHERE details->>'cloud_account_id' = :a ORDER BY dedup_key",
        a=str(account_id),
    )
    return assets, accessors, edges, findings


def test_synthetic_account_matches_the_answer_sheet(cloud, app_engine, admin_engine):
    _, org_id, account_id = cloud
    result = ingest_as_app(app_engine, org_id, account_id, synthetic_inventory())
    assets, accessors, edges, findings = model(admin_engine, account_id)
    sheet = answer_sheet()

    assert len(assets) == 5 and {a["state"] for a in assets} == {"active"}
    assert all(a["external_key"].startswith("arn:aws:s3:::") for a in assets)
    assert len(accessors) == 9
    assert {a["accessor_type"] for a in accessors} == {"aws_iam_user", "aws_iam_role"}
    assert {a["product"] for a in accessors} == {"aws"}
    assert {a["can_send_out"] for a in accessors} == {None}

    # 21 reach edges, exactly the answer sheet's.
    assert len(edges) == len(sheet["reach"]) == 21
    assert {
        (e["principal"], e["bucket"], e["can_read"], e["can_write"], e["evidence"]["conditional"])
        for e in edges
    } == {
        (r["principal_arn"], r["bucket_arn"], r["can_read"], r["can_write"], r["conditional"])
        for r in sheet["reach"]
    }
    for e in edges:
        assert e["evidence_kind"] == "iam_identity_policy"
        assert e["confidence"] == "inferred"
        assert e["can_send_out"] is None and e["resolved_at"] is None
        assert e["evidence"]["policy_keys"]

    # The answer sheet's 17 findings; AWS-ROOT-001 has one row per root problem.
    triples = {(f["rule_id"], f["details"]["subject_arn"], f["severity"]) for f in findings}
    assert triples == {(f["rule_id"], f["subject_arn"], f["severity"]) for f in sheet["findings"]}
    assert len(triples) == sheet["findings_total"] == 17
    assert len(findings) == result.findings == 18
    assert {f["status"] for f in findings} == {"open"}
    assert result.summary == {
        "buckets": 5,
        "users": 2,
        "roles": 7,
        "findings": {"high": 6, "medium": 4, "low": 8},
    }

    # Each finding points at its subject: bucket -> asset, user/role -> accessor, root -> none.
    asset_by_id = {a["id"]: a["external_key"] for a in assets}
    accessor_by_id = {a["id"]: a["external_key"] for a in accessors}
    for f in findings:
        subject, kind = f["details"]["subject_arn"], f["details"]["subject_kind"]
        assert f["details"]["title"] and f["details"]["fix"]
        if kind == "bucket":
            assert asset_by_id[f["asset_id"]] == subject and f["accessor_id"] is None
        elif kind in ("user", "role"):
            assert accessor_by_id[f["accessor_id"]] == subject and f["asset_id"] is None
        else:
            assert kind == "account" and f["asset_id"] is None and f["accessor_id"] is None


def test_second_identical_scan_changes_nothing_but_last_seen(cloud, app_engine, admin_engine):
    _, org_id, account_id = cloud
    ingest_as_app(app_engine, org_id, account_id, synthetic_inventory())
    before = model(admin_engine, account_id)
    result = ingest_as_app(app_engine, org_id, account_id, synthetic_inventory())
    after = model(admin_engine, account_id)

    assert result.resolved_findings == 0 and result.missing_assets == 0
    assert result.resolved_edges == 0
    for old, new in zip(before, after, strict=True):
        assert [r["id"] for r in old] == [r["id"] for r in new]
    assets0, accessors0, _, findings0 = before
    assets1, accessors1, edges1, findings1 = after
    assert all(n["last_seen_at"] > o["last_seen_at"] for o, n in zip(assets0, assets1, strict=True))
    assert all(
        n["last_seen_at"] > o["last_seen_at"] for o, n in zip(accessors0, accessors1, strict=True)
    )
    assert all(
        n["last_seen_at"] > o["last_seen_at"] for o, n in zip(findings0, findings1, strict=True)
    )
    assert all(
        n["first_seen_at"] == o["first_seen_at"] for o, n in zip(findings0, findings1, strict=True)
    )
    assert {f["status"] for f in findings1} == {"open"}
    assert {e["resolved_at"] for e in edges1} == {None}


def test_fixed_finding_resolves_and_reopens_when_it_returns(cloud, app_engine, admin_engine):
    _, org_id, account_id = cloud
    ingest_as_app(app_engine, org_id, account_id, synthetic_inventory())

    fixed = synthetic_inventory()
    bucket = next(b for b in fixed["buckets"] if b["name"] == "ds-synth-open-config")
    bucket["versioning"] = "Enabled"
    result = ingest_as_app(app_engine, org_id, account_id, fixed)
    assert result.resolved_findings == 1
    _, _, _, findings = model(admin_engine, account_id)
    (gone,) = [f for f in findings if f["status"] == "resolved"]
    assert gone["rule_id"] == "AWS-S3-003" and gone["details"]["subject_arn"] == bucket["arn"]
    assert gone["resolved_at"] is not None

    ingest_as_app(app_engine, org_id, account_id, synthetic_inventory())
    _, _, _, findings = model(admin_engine, account_id)
    back = next(f for f in findings if f["id"] == gone["id"])
    assert back["status"] == "open" and back["resolved_at"] is None
    assert len(findings) == 18


def test_partial_scan_never_marks_anything_missing(cloud, app_engine, admin_engine):
    _, org_id, account_id = cloud
    ingest_as_app(app_engine, org_id, account_id, synthetic_inventory())

    partial = synthetic_inventory()
    partial["partial"] = True
    partial["buckets"] = [b for b in partial["buckets"] if b["name"] != "ds-synth-public-site"]
    partial["reach"] = [r for r in partial["reach"] if "public-site" not in r["bucket_arn"]]
    result = ingest_as_app(app_engine, org_id, account_id, partial)
    assert result.partial and result.missing_assets == 0 and result.resolved_findings == 0

    assets, _, edges, findings = model(admin_engine, account_id)
    assert {a["state"] for a in assets} == {"active"}
    assert {f["status"] for f in findings} == {"open"}
    assert {e["resolved_at"] for e in edges} == {None}


def test_complete_scan_marks_a_removed_bucket_missing(cloud, app_engine, admin_engine):
    _, org_id, account_id = cloud
    ingest_as_app(app_engine, org_id, account_id, synthetic_inventory())

    removed = synthetic_inventory()
    arn = "arn:aws:s3:::ds-synth-open-config"
    removed["buckets"] = [b for b in removed["buckets"] if b["arn"] != arn]
    removed["reach"] = [r for r in removed["reach"] if r["bucket_arn"] != arn]
    result = ingest_as_app(app_engine, org_id, account_id, removed)
    assert result.missing_assets == 1
    # S3-002, S3-003 and S3-004 of the removed bucket.
    assert result.resolved_findings == 3

    assets, _, edges, findings = model(admin_engine, account_id)
    state = {a["external_key"]: a["state"] for a in assets}
    assert state.pop(arn) == "missing"
    assert set(state.values()) == {"active"}
    for f in findings:
        on_removed = f["details"]["subject_arn"] == arn
        assert f["status"] == ("resolved" if on_removed else "open")
    for e in edges:
        assert (e["resolved_at"] is not None) == (e["bucket"] == arn)

    # The bucket comes back: active again, its findings reopen with the same ids.
    ingest_as_app(app_engine, org_id, account_id, synthetic_inventory())
    assets, _, edges, findings = model(admin_engine, account_id)
    assert {a["state"] for a in assets} == {"active"}
    assert {f["status"] for f in findings} == {"open"} and len(findings) == 18
    assert {e["resolved_at"] for e in edges} == {None}


def test_no_full_key_id_or_secret_is_stored(cloud, app_engine, admin_engine):
    _, org_id, account_id = cloud
    inv = synthetic_inventory()
    # Even if a scanner bug sent a whole key id, only its last 4 characters may be stored.
    inv["users"][0]["access_keys"][0]["key_id_last4"] = "AKIAABCDEFGHIJKLMNOP"
    ingest_as_app(app_engine, org_id, account_id, inv)
    stored = json.dumps(model(admin_engine, account_id), default=str)
    assert not FULL_KEY.search(stored)
    for word in ("SecretAccessKey", "SessionToken", "aws_secret_access_key", '"Statement"'):
        assert word not in stored
    account = rows(admin_engine, "SELECT * FROM cloud_accounts WHERE id = :a", a=account_id)[0]
    # The external ID lives on the account only: never copied into findings or facts.
    assert account["external_id"] not in stored


def test_two_organizations_keep_separate_rows(client, make_account, make_org, app_engine):
    a_owner, b_owner = make_account("a"), make_account("b")
    a_org, b_org = make_org(a_owner, "A Cloud")["id"], make_org(b_owner, "B Cloud")["id"]
    a_acc = connect(client, a_owner, a_org)["id"]
    b_acc = connect(client, b_owner, b_org)["id"]
    ingest_as_app(app_engine, a_org, a_acc, synthetic_inventory())
    ingest_as_app(app_engine, b_org, b_acc, synthetic_inventory())
    # Same AWS account in two tenants: separate rows, separate dedup keys.
    for org in (a_org, b_org):
        with app_engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": org})
            assert conn.execute(text("SELECT count(*) FROM assets")).scalar() == 5
            assert (
                conn.execute(
                    text("SELECT count(*) FROM findings WHERE rule_id LIKE 'AWS-%'")
                ).scalar()
                == 18
            )
    assert scalar(app_engine, "SELECT count(*) FROM findings") == 0  # no context, no rows
