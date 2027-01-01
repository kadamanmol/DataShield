"""Full schema_version 1 scan of the synthetic account (version 1) against
synthetic-environment/aws/answer_sheet.json. Version 2 is in test_inventory_v2.py.

`expected_findings` below is a small reference reading of the contract's rule table, used
only to prove the answer sheet is consistent with the inventory the scanner produces; the
real rules engine lives in app.rules and is tested on its own."""

import json
import re
from datetime import datetime, timedelta

import pytest

from app.cloud.aws import SCANNER_VERSIONS, scan
from app.cloud.aws.reach import statements
from tests.unit.cloud.synthetic import load_build_account

TOP_KEYS = {
    "schema_version",
    "scanner_version",
    "account_id",
    "scanned_at",
    "partial",
    "coverage",
    "account",
    "buckets",
    "users",
    "groups",
    "roles",
    "policies",
    "reach",
    "errors",
}
BUCKET_KEYS = {
    "name",
    "arn",
    "region",
    "created_at",
    "public_access_block",
    "policy_is_public",
    "acl_public",
    "encryption",
    "versioning",
    "logging_enabled",
    "tags",
    "errors",
}
USER_KEYS = {
    "name",
    "arn",
    "id",
    "created_at",
    "password_enabled",
    "password_last_used_at",
    "mfa_active",
    "access_keys",
    "groups",
    "attached_policy_arns",
    "inline_policy_keys",
}
ROLE_KEYS = {
    "name",
    "arn",
    "id",
    "created_at",
    "last_used_at",
    "service_linked",
    "trust_policy",
    "attached_policy_arns",
    "inline_policy_keys",
}


@pytest.fixture(scope="module")
def build():
    return load_build_account()


@pytest.fixture(scope="module")
def raw_inventory(build):
    with build.synthetic_account() as session:
        return scan(session, build.ACCOUNT_ID, schema_version=1)


@pytest.fixture(scope="module")
def inventory(build, raw_inventory):
    return build.fill_unsimulated(json.loads(json.dumps(raw_inventory)))


def test_shape_matches_schema_version_1(build, raw_inventory):
    inv = raw_inventory
    assert set(inv) == TOP_KEYS
    assert inv["schema_version"] == 1
    assert inv["scanner_version"] == SCANNER_VERSIONS[1] == "aws-scanner/1.0.0"
    assert inv["account_id"] == build.ACCOUNT_ID
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", inv["scanned_at"])
    assert inv["partial"] is False and inv["errors"] == []
    assert set(inv["account"]) == {"s3_public_access_block", "root"}
    assert all(set(b) == BUCKET_KEYS for b in inv["buckets"])
    assert all(set(u) == USER_KEYS for u in inv["users"])
    assert all(set(r) == ROLE_KEYS for r in inv["roles"])
    assert all(
        set(g) == {"name", "arn", "attached_policy_arns", "inline_policy_keys"}
        for g in inv["groups"]
    )
    for p in inv["policies"].values():
        assert set(p) == {"name", "aws_managed", "document"}
    for c in inv["coverage"]:
        assert set(c) == {"permission", "status", "feature"}
        assert c["status"] in {"ok", "not_tested"}
    json.dumps(inv)  # JSON-serialisable as is


def test_moto_gaps_stay_unknown_until_filled(raw_inventory):
    # moto's credential report has no root row: unknown, never a guess
    assert raw_inventory["account"]["root"] == {"mfa_active": None, "access_keys_active": None}


def test_no_secret_or_full_key_id_in_the_inventory(raw_inventory):
    text = json.dumps(raw_inventory)
    assert not re.search(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b", text)
    assert "SecretAccessKey" not in text and "SessionToken" not in text
    for user in raw_inventory["users"]:
        for key in user["access_keys"]:
            assert len(key["key_id_last4"]) == 4


def test_reach_matches_the_answer_sheet_exactly(build, raw_inventory):
    sheet = build.answer_sheet()
    assert sheet["reach_complete"] is True
    assert raw_inventory["reach"] == sheet["reach"]


def test_inventory_facts(build, inventory):
    buckets = {b["name"]: b for b in inventory["buckets"]}
    assert set(buckets) == {
        build.PUBLIC_SITE,
        build.PUBLIC_ACL,
        build.OPEN_CONFIG,
        build.PRIVATE_RECORDS,
        build.ACCESS_LOGS,
    }
    assert buckets[build.PRIVATE_RECORDS]["region"] == "ap-south-1"
    assert buckets[build.PRIVATE_RECORDS]["encryption"]["algorithm"] == "aws:kms"
    assert buckets[build.PUBLIC_SITE]["tags"] == {"env": "prod"}
    users = {u["name"]: u for u in inventory["users"]}
    assert users[build.ANALYST_USER]["groups"] == [build.READERS_GROUP]
    assert users[build.ADMIN_USER]["attached_policy_arns"] == [build.ADMIN_POLICY_ARN]
    roles = {r["name"]: r for r in inventory["roles"]}
    assert roles[build.SERVICE_LINKED_ROLE]["service_linked"] is True
    assert inventory["policies"][build.ADMIN_POLICY_ARN]["aws_managed"] is True


# --- reference reading of the rule table (to check the answer sheet) ------------------


def _blocks_all(pab):
    return bool(pab) and all(pab.values())


def _admin(doc):
    for st in statements(doc):
        acts = st.get("Action")
        acts = acts if isinstance(acts, list) else [acts]
        res = st.get("Resource")
        res = res if isinstance(res, list) else [res]
        if st.get("Effect") == "Allow" and "*" in acts and "*" in res:
            return True
    return False


def expected_findings(inv):
    hits = set()
    account_blocks = _blocks_all(inv["account"]["s3_public_access_block"])
    for b in inv["buckets"]:
        arn, blocked = b["arn"], account_blocks or _blocks_all(b["public_access_block"])
        public = b["policy_is_public"] or b["acl_public"]
        if public and not blocked:
            hits.add(("AWS-S3-001", arn, "high"))
        elif not blocked:
            hits.add(("AWS-S3-002", arn, "medium"))
        if b["versioning"] != "Enabled":
            hits.add(("AWS-S3-003", arn, "low"))
        if not b["logging_enabled"]:
            hits.add(("AWS-S3-004", arn, "low"))
    now = datetime.fromisoformat(inv["scanned_at"].replace("Z", "+00:00"))
    old = now - timedelta(days=90)

    def when(s):
        return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None

    groups = {g["name"]: g for g in inv["groups"]}
    for u in inv["users"]:
        keys = u["attached_policy_arns"] + u["inline_policy_keys"]
        for g in u["groups"]:
            keys += groups[g]["attached_policy_arns"] + groups[g]["inline_policy_keys"]
        if any(_admin(inv["policies"][k]["document"]) for k in keys):
            hits.add(("AWS-IAM-001", u["arn"], "high"))
        if u["password_enabled"] and not u["mfa_active"]:
            hits.add(("AWS-IAM-005", u["arn"], "medium"))
        for k in u["access_keys"]:
            if k["status"] != "Active":
                continue
            created, used = when(k["created_at"]), when(k["last_used_at"])
            if (used is None and created < old) or (used is not None and used < old):
                hits.add(("AWS-IAM-003", u["arn"], "medium"))
            elif created < old:
                hits.add(("AWS-IAM-004", u["arn"], "low"))
    for r in inv["roles"]:
        keys = r["attached_policy_arns"] + r["inline_policy_keys"]
        if not r["service_linked"] and any(_admin(inv["policies"][k]["document"]) for k in keys):
            hits.add(("AWS-IAM-001", r["arn"], "high"))
        for st in statements(r["trust_policy"]):
            principal = st.get("Principal")
            aws = principal.get("AWS") if isinstance(principal, dict) else principal
            aws = aws if isinstance(aws, list) else [aws]
            ext = "sts:ExternalId" in json.dumps(st.get("Condition") or {})
            if "*" in aws:
                hits.add(("AWS-IAM-002", r["arn"], "high"))
            elif any(a and f":{inv['account_id']}:" not in a for a in aws) and not ext:
                hits.add(("AWS-IAM-002", r["arn"], "medium"))
    root = inv["account"]["root"]
    if root["access_keys_active"] or root["mfa_active"] is False:
        hits.add(("AWS-ROOT-001", f"arn:aws:iam::{inv['account_id']}:root", "high"))
    return hits


def test_answer_sheet_findings_follow_from_the_inventory(build, inventory):
    sheet = build.answer_sheet()
    listed = {(f["rule_id"], f["subject_arn"], f["severity"]) for f in sheet["findings"]}
    assert len(listed) == len(sheet["findings"]) == sheet["findings_total"]
    assert expected_findings(inventory) == listed
    by_sev = {}
    for _, _, sev in listed:
        by_sev[sev] = by_sev.get(sev, 0) + 1
    assert by_sev == sheet["findings_by_severity"]
    fired = {(r, s) for r, s, _ in listed}
    for item in sheet["must_not_fire"]:
        assert (item["rule_id"], item["subject_arn"]) not in fired, item
    subjects = {b["arn"] for b in inventory["buckets"]}
    subjects |= {u["arn"] for u in inventory["users"]} | {r["arn"] for r in inventory["roles"]}
    subjects.add(f"arn:aws:iam::{build.ACCOUNT_ID}:root")
    for item in sheet["findings"] + sheet["must_not_fire"]:
        assert item["subject_arn"] in subjects, item


def test_fill_unsimulated_is_relative_to_scanned_at(inventory):
    at = datetime.fromisoformat(inventory["scanned_at"].replace("Z", "+00:00"))
    users = {u["name"]: u for u in inventory["users"]}
    (admin_key,) = users["ds-synth-admin"]["access_keys"]
    created = datetime.fromisoformat(admin_key["created_at"].replace("Z", "+00:00"))
    assert (at - created).days == 400 and admin_key["last_used_at"] is None
    assert inventory["account"]["root"] == {"mfa_active": False, "access_keys_active": True}


def test_access_denied_on_one_bucket_gives_a_partial_scan_that_completes(build):
    with build.synthetic_account() as session:
        build.deny_operation(session, "s3", "GetBucketTagging", build.PRIVATE_RECORDS)
        inv = scan(session, build.ACCOUNT_ID, schema_version=1)
    assert inv["partial"] is True
    buckets = {b["name"]: b for b in inv["buckets"]}
    assert len(buckets) == 5
    assert buckets[build.PRIVATE_RECORDS]["errors"] == [
        {"operation": "GetBucketTagging", "code": "AccessDenied"}
    ]
    assert buckets[build.PRIVATE_RECORDS]["tags"] is None
    assert buckets[build.PRIVATE_RECORDS]["versioning"] == "Enabled"
    assert all(b["errors"] == [] for n, b in buckets.items() if n != build.PRIVATE_RECORDS)
    assert inv["errors"] == [
        {
            "service": "s3",
            "operation": "GetBucketTagging",
            "code": "AccessDenied",
            "resource": f"arn:aws:s3:::{build.PRIVATE_RECORDS}",
        }
    ]
    cov = {c["permission"]: c["status"] for c in inv["coverage"]}
    assert cov["s3:GetBucketTagging"] == "partial"
    assert len(inv["users"]) == 2 and len(inv["reach"]) == 21  # the rest is complete


def test_iam_refusal_is_partial_not_fatal(build):
    with build.synthetic_account() as session:
        build.deny_operation(session, "iam", "GetPolicyVersion")
        inv = scan(session, build.ACCOUNT_ID, schema_version=1)
    assert inv["partial"] is True
    assert inv["policies"][build.ADMIN_POLICY_ARN]["document"] is None
    # the admin's reach came only from that policy: not guessed
    admin = f"arn:aws:iam::{build.ACCOUNT_ID}:user/{build.ADMIN_USER}"
    assert all(r["principal_arn"] != admin for r in inv["reach"])
    assert {c["permission"]: c["status"] for c in inv["coverage"]}[
        "iam:GetPolicyVersion"
    ] == "denied"


def test_synthetic_inventory_helper(build):
    inv = build.synthetic_inventory()
    assert inv["account"]["root"]["mfa_active"] is False
    assert inv["reach"] == build.answer_sheet()["reach"]
