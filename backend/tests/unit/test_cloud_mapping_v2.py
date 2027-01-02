"""Pure pieces of the v2 ingest (app.cloud.mapping_v2): RDS, KMS and trail assets, bucket and
identity facts, key policy summaries, principals that are not IAM identities, effective reach
-> access edges and reading edges back for the API. No database: runs with
`pytest --noconftest tests/unit`. The database side is in tests/test_cloud_operations.py."""

import json
import uuid

from app.cloud import mapping, mapping_v2
from tests.unit.cloud import standins
from tests.unit.cloud.frozen import (
    AWS_KEY,
    BOUNDARY,
    CONDITION_VALUE,
    OPEN_CONFIG,
    OPEN_KEY,
    PRIVATE_DB,
    PRIVATE_RECORDS,
    PUBLIC_DB,
    PUBLIC_SITE,
    RECORDS_KEY,
    TRAIL,
    inventory_v1,
    inventory_v2,
)

ORG = uuid.UUID("00000000-0000-4000-8000-000000000001")
ACCOUNT = uuid.UUID("00000000-0000-4000-8000-0000000000aa")
BASE = {"organization_id": ORG, "source_kind": "cloud_account", "source_id": ACCOUNT}


def reach() -> list[dict]:
    return [mapping_v2.reach_dict(r) for r in standins.reach_rows()]


def test_schema_version():
    assert mapping_v2.schema_version(inventory_v1()) == 1
    assert mapping_v2.schema_version(inventory_v2()) == 2
    assert mapping_v2.schema_version({}) == 1
    assert mapping_v2.schema_version({"schema_version": "x"}) == 1


def test_resource_rows():
    rows = mapping_v2.resource_rows(inventory_v2(), BASE)
    by_key = {r["external_key"]: r for r in rows}
    assert [r["external_key"] for r in rows] == sorted(by_key)
    assert set(by_key) == {PUBLIC_DB, PRIVATE_DB, RECORDS_KEY, OPEN_KEY, AWS_KEY, TRAIL}
    assert {r["asset_type"] for r in rows} == {"rds_instance", "kms_key", "cloudtrail_trail"}
    for r in rows:
        assert r["organization_id"] == ORG and r["source_id"] == ACCOUNT
        assert r["parent_asset_id"] is None and r["attributes"]["arn"] == r["external_key"]
        assert r["attributes"]["region"]

    db = by_key[PUBLIC_DB]
    assert db["asset_type"] == "rds_instance" and db["display_path"] == "ds-synth-public-db"
    assert db["attributes"]["publicly_accessible"] is True
    assert db["attributes"]["storage_encrypted"] is False
    assert db["attributes"]["backup_retention_days"] == 0
    assert db["attributes"]["engine"] == "postgres"

    key = by_key[OPEN_KEY]
    assert key["display_path"] == "alias/app"  # first alias in order
    assert key["attributes"]["rotation_enabled"] is False
    assert "policy" not in key["attributes"]
    assert key["attributes"]["policy_summary"] == {
        "principals": [
            {"type": "AWS", "value": "*"},
            {"type": "AWS", "value": "arn:aws:iam::210987654321:root"},
        ],
        "has_conditions": True,
    }
    assert by_key[AWS_KEY]["attributes"]["policy_summary"] is None
    assert by_key[RECORDS_KEY]["attributes"]["policy_summary"]["has_conditions"] is False

    trail = by_key[TRAIL]
    assert trail["display_path"] == "ds-synth-main"
    assert trail["attributes"]["region"] == "us-east-1"
    assert trail["attributes"]["is_multi_region"] is False
    assert trail["attributes"]["log_file_validation"] is False

    # No condition value anywhere, even in the summaries.
    assert CONDITION_VALUE not in json.dumps(rows, default=str)


def test_resource_rows_skip_bad_items_and_sanitise_errors():
    inv = inventory_v2()
    inv["rds_instances"].append({"id": "no-arn"})
    inv["rds_instances"].append("nonsense")
    inv["trails"][0]["errors"] = [
        {
            "service": "cloudtrail",
            "operation": "GetTrailStatus",
            "code": "AccessDenied",
            "message": "request id 42",
        }
    ]
    rows = mapping_v2.resource_rows(inv, BASE)
    assert len(rows) == 6
    (trail,) = [r for r in rows if r["asset_type"] == "cloudtrail_trail"]
    assert trail["attributes"]["errors"] == [
        {"service": "cloudtrail", "operation": "GetTrailStatus", "code": "AccessDenied"}
    ]
    assert mapping_v2.resource_rows(inventory_v1(), BASE) == []


def test_bucket_rows_add_policy_redacted_and_kms_key():
    rows = {r["external_key"]: r for r in mapping_v2.bucket_rows(inventory_v2(), BASE)}
    v1 = {r["external_key"]: r for r in mapping.bucket_rows(inventory_v2(), BASE)}
    assert set(rows) == set(v1)
    for key, r in rows.items():
        # Every v1 fact is still there, with the same value.
        for k, v in v1[key]["attributes"].items():
            assert r["attributes"][k] == v
    site = rows[PUBLIC_SITE]["attributes"]
    assert site["policy"]["Statement"][0]["Principal"] == "*"
    assert site["policy_read"] is True and site["kms_key_arn"] is None
    records = rows[PRIVATE_RECORDS]["attributes"]
    assert records["kms_key_arn"] == RECORDS_KEY
    assert records["policy"]["Statement"][0]["Condition"] == {
        "StringEquals": {"aws:PrincipalTag/team": "<redacted>"}
    }
    unread = rows[OPEN_CONFIG]["attributes"]
    assert unread["policy"] is None and unread["policy_read"] is False
    assert CONDITION_VALUE not in json.dumps(rows, default=str)


def test_redact_conditions():
    assert mapping_v2.redact_conditions(None) is None
    doc = {"Statement": {"Effect": "Deny", "Condition": "odd"}}
    assert mapping_v2.redact_conditions(doc) == {
        "Statement": {"Effect": "Deny", "Condition": "<redacted>"}
    }
    doc = {"Statement": [{"Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
    out = mapping_v2.redact_conditions(doc)
    assert out == {"Statement": [{"Condition": {"Bool": {"aws:SecureTransport": "<redacted>"}}}]}
    assert doc["Statement"][0]["Condition"]["Bool"]["aws:SecureTransport"] == "false"  # a copy


def test_identity_rows_add_the_boundary():
    rows = {r["name"]: r for r in mapping_v2.identity_rows(inventory_v2(), BASE)}
    assert rows["ds-synth-auditor"]["attributes"]["permissions_boundary_arn"] == BOUNDARY
    assert rows["ds-synth-auditor"]["attributes"]["permissions_boundary_name"] == "ds-synth-no-s3"
    assert rows["ds-synth-admin"]["attributes"]["permissions_boundary_arn"] is None
    assert rows["ds-synth-admin"]["attributes"]["permissions_boundary_name"] is None
    v1 = {r["name"]: r for r in mapping.identity_rows(inventory_v2(), BASE)}
    for name, r in rows.items():
        assert {k: v for k, v in r["attributes"].items() if "boundary" not in k} == v1[name][
            "attributes"
        ]


def test_seen_subjects_and_summary():
    inv = inventory_v2()
    seen = mapping_v2.seen_subjects(inv)
    assert {PUBLIC_DB, RECORDS_KEY, AWS_KEY, TRAIL, PUBLIC_SITE} <= seen
    assert "arn:aws:iam::123456789012:root" in seen
    findings = [standins.finding(*f) for f in standins.FINDINGS]
    assert mapping_v2.summary(inv, findings) == {
        "buckets": 5,
        "users": 2,
        "roles": 7,
        "databases": 2,
        "keys": 3,
        "trails": 1,
        "findings": {"high": 5, "medium": 1, "low": 1},
    }


def test_principal_keys_and_rows():
    assert mapping_v2.principal_key("*", "anyone", ACCOUNT) == f"*@{ACCOUNT}"
    assert (
        mapping_v2.principal_key(standins.PARTNER_ROOT, "external_account", ACCOUNT)
        == standins.PARTNER_ROOT
    )
    assert mapping_v2.principal_key(standins.ANALYST, "user", ACCOUNT) == standins.ANALYST
    assert (
        mapping_v2.principal_key(standins.LOG_SERVICE, "aws_service", ACCOUNT)
        == f"{standins.LOG_SERVICE}@{ACCOUNT}"
    )
    rows = mapping_v2.principal_rows(reach(), BASE, ACCOUNT)
    assert [(r["accessor_type"], r["name"], r["external_key"]) for r in rows] == sorted(
        [
            ("aws_anyone", "Anyone", f"*@{ACCOUNT}"),
            ("aws_external_account", "AWS account 210987654321", standins.PARTNER_ROOT),
            ("aws_service", standins.LOG_SERVICE, f"{standins.LOG_SERVICE}@{ACCOUNT}"),
        ],
        key=lambda t: t[2],
    )
    for r in rows:
        assert r["product"] == "aws" and r["can_send_out"] is None
        assert r["source_id"] == ACCOUNT
    partner = next(r for r in rows if r["accessor_type"] == "aws_external_account")
    assert partner["attributes"] == {
        "arn": standins.PARTNER_ROOT,
        "principal_kind": "external_account",
        "account_id": "210987654321",
    }


def test_external_unknown_principal_is_surfaced_not_dropped():
    # A Federated/CanonicalUser grant reaches the exposure model as its own accessor,
    # scoped per connected account, rather than being silently dropped.
    fed = "cognito-identity.amazonaws.com"
    assert mapping_v2.principal_key(fed, "external_unknown", ACCOUNT) == mapping_v2.external_key(
        f"{fed}@{ACCOUNT}"
    )
    rows = mapping_v2.principal_rows(
        [{"principal_kind": "external_unknown", "principal_arn": fed}], BASE, ACCOUNT
    )
    assert len(rows) == 1
    r = rows[0]
    assert r["accessor_type"] == "aws_external_unknown"
    assert r["external_key"] == mapping_v2.external_key(f"{fed}@{ACCOUNT}")
    assert r["attributes"] == {"arn": fed, "principal_kind": "external_unknown", "account_id": None}


def test_effective_edge_facts_merge_and_skip():
    identities = {r["external_key"] for r in mapping_v2.identity_rows(inventory_v2(), BASE)}
    buckets = {r["external_key"] for r in mapping_v2.bucket_rows(inventory_v2(), BASE)}
    facts = mapping_v2.effective_edge_facts(reach(), identities, buckets, ACCOUNT)
    by_pair = {(f.accessor_key, f.asset_key): f for f in facts}
    assert [(f.accessor_key, f.asset_key) for f in facts] == sorted(by_pair)
    assert len(facts) == 6
    assert all(f.evidence_kind == "aws_effective_access" for f in facts)
    assert not any(standins.GHOST in k for k, _ in by_pair)

    merged = by_pair[(standins.ANALYST, OPEN_CONFIG)]
    assert merged.can_read and merged.can_write
    assert merged.confidence == "effective"
    assert merged.evidence["decision"] == "allowed" and merged.evidence["conditional"] is False
    assert merged.evidence["via"] == ["identity_policy"]  # the best row's path
    assert merged.evidence["paths"] == 2
    assert merged.evidence["policy_keys"] == [
        "role/ds-synth-data-pipeline/s3-all",
        "user/ds-synth-analyst/read",
    ]
    assert merged.evidence["principal_kind"] == "user"

    partner = by_pair[(standins.PARTNER_ROOT, PRIVATE_RECORDS)]
    assert partner.confidence == "inferred" and partner.evidence["decision"] == "conditional"
    assert partner.evidence["conditional"] is True
    assert partner.evidence["limits"] == {
        "boundary": "none",
        "scp": "not_available",
        "kms": "unknown",
    }
    anyone = by_pair[(f"*@{ACCOUNT}", PUBLIC_SITE)]
    assert anyone.can_read and not anyone.can_write
    assert anyone.evidence["principal_arn"] == "*" and anyone.evidence["via"] == ["bucket_policy"]
    service = by_pair[(f"{standins.LOG_SERVICE}@{ACCOUNT}", standins.ACCESS_LOGS)]
    assert service.can_write and not service.can_read


def test_effective_edge_facts_ignore_unknown_kinds_and_buckets():
    rows = reach()
    rows.append({**rows[0], "principal_kind": "martian"})
    rows.append({**rows[0], "bucket_arn": "arn:aws:s3:::not-scanned"})
    rows.append({"principal_arn": None})
    identities = {standins.ANALYST}
    facts = mapping_v2.effective_edge_facts(rows, identities, {OPEN_CONFIG}, ACCOUNT)
    assert [(f.accessor_key, f.asset_key) for f in facts] == [(standins.ANALYST, OPEN_CONFIG)]


def test_reach_dict():
    (first, *_) = standins.reach_rows()
    assert mapping_v2.reach_dict(first) == first.to_dict()
    assert mapping_v2.reach_dict({"a": 1}) == {"a": 1}
    assert mapping_v2.reach_dict(42) is None


def _stored(kind, evidence, accessor_type="aws_iam_user", confidence="inferred"):
    return mapping_v2.StoredEdge(
        accessor_id="a1",
        name="ds-synth-analyst",
        accessor_type=accessor_type,
        accessor_arn=standins.ANALYST,
        can_read=True,
        can_write=False,
        evidence_kind=kind,
        evidence=evidence,
        confidence=confidence,
    )


def test_reach_out_for_both_edge_kinds():
    v1 = _stored("iam_identity_policy", {"policy_keys": ["k"], "conditional": True})
    out = mapping_v2.reach_out(v1, OPEN_CONFIG)
    assert out == {
        "accessor_id": "a1",
        "name": "ds-synth-analyst",
        "principal_arn": standins.ANALYST,
        "principal_kind": "user",
        "bucket_arn": OPEN_CONFIG,
        "can_read": True,
        "can_write": False,
        "decision": "conditional",
        "via": ["identity_policy"],
        "policy_keys": ["k"],
        "limits": {"boundary": "unknown", "scp": "not_available", "kms": "unknown"},
        "confidence": "inferred",
    }
    identities = {standins.ANALYST}
    (fact,) = mapping_v2.effective_edge_facts(reach()[:2], identities, {OPEN_CONFIG}, ACCOUNT)
    v2 = _stored("aws_effective_access", fact.evidence, confidence=fact.confidence)
    out = mapping_v2.reach_out(v2, OPEN_CONFIG)
    assert out["decision"] == "allowed" and out["confidence"] == "effective"
    assert out["via"] == ["identity_policy"] and out["limits"] == standins.CHECKED
    role = _stored("iam_identity_policy", {}, accessor_type="aws_iam_role")
    assert mapping_v2.reach_out(role, OPEN_CONFIG)["principal_kind"] == "role"
    assert mapping_v2.reach_out(role, OPEN_CONFIG)["decision"] == "allowed"


def test_prefer_effective():
    v1 = _stored("iam_identity_policy", {})
    v2 = _stored("aws_effective_access", {"decision": "allowed"})
    assert mapping_v2.prefer_effective([v1, v2]) == [v2]
    assert mapping_v2.prefer_effective([v2, v1]) == [v2]
    assert mapping_v2.prefer_effective([v1]) == [v1]


def test_finding_facts_work_for_v2_subjects():
    findings = [standins.finding(*f) for f in standins.FINDINGS]
    facts = mapping.finding_facts(findings, ORG, ACCOUNT)
    assert len(facts) == 7
    by_rule = {f.rule_id: f for f in facts}
    assert by_rule["AWS-RDS-001"].subject_key == PUBLIC_DB
    assert by_rule["AWS-KMS-002"].details["cloud_account_id"] == str(ACCOUNT)
    assert all(f.rule_id.startswith(mapping.RULE_PREFIX) for f in facts)
