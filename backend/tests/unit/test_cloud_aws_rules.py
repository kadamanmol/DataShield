"""AWS rules engine (app.rules.cloud_aws): pure, over the scanner's inventory dict.

No database, no moto, no network: runs with `pytest --noconftest`. The fixture below follows
the inventory JSON (schema_version 1) in docs/product/features/aws-scanner-v1.md exactly.
"""

import copy
import json
import re
from datetime import UTC, datetime, timedelta

import pytest

from app.rules.catalog import CLOUD_AWS_RULES, CLOUD_AWS_VERSION
from app.rules.cloud_aws import (
    SEVERITY_LOGIC,
    CloudFinding,
    evaluate,
    evaluate_all,
    policy_grants_full_admin,
    trust_risk,
)

NOW = datetime(2027, 1, 1, 10, 0, tzinfo=UTC)
ACCOUNT = "111122223333"
OTHER = "444455556666"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
READ_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"
FULL_KEY = re.compile(r"(AKIA|ASIA)[A-Z0-9]{16}")


def ago(days: float) -> str:
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def doc(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


ADMIN_DOC = doc({"Effect": "Allow", "Action": "*", "Resource": "*"})
READ_DOC = doc({"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": "*"})
BLOCKED = {
    "block_public_acls": True,
    "ignore_public_acls": True,
    "block_public_policy": True,
    "restrict_public_buckets": True,
}
OPEN = dict.fromkeys(BLOCKED, False)


def bucket(name: str, **kw) -> dict:
    b = {
        "name": name,
        "arn": f"arn:aws:s3:::{name}",
        "region": "ap-south-1",
        "created_at": "2025-01-01T00:00:00Z",
        "public_access_block": dict(BLOCKED),
        "policy_is_public": False,
        "acl_public": False,
        "encryption": {"algorithm": "AES256", "kms_key_id": None},
        "versioning": "Enabled",
        "logging_enabled": True,
        "tags": {},
        "errors": [],
    }
    b.update(kw)
    return b


def key(last4: str, *, created: float, used: float | None, status: str = "Active") -> dict:
    return {
        "key_id_last4": last4,
        "status": status,
        "created_at": ago(created),
        "last_used_at": None if used is None else ago(used),
    }


def user(name: str, **kw) -> dict:
    u = {
        "name": name,
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "id": "AIDAEXAMPLEUSERID0001",
        "created_at": "2025-01-01T00:00:00Z",
        "password_enabled": False,
        "password_last_used_at": None,
        "mfa_active": False,
        "access_keys": [],
        "groups": [],
        "attached_policy_arns": [],
        "inline_policy_keys": [],
    }
    u.update(kw)
    return u


def trust(*statements: dict) -> dict:
    return doc(*statements)


def assume(principal, condition: dict | None = None) -> dict:
    st = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition is not None:
        st["Condition"] = condition
    return st


def role(name: str, **kw) -> dict:
    r = {
        "name": name,
        "arn": f"arn:aws:iam::{ACCOUNT}:role/{name}",
        "id": "AROAEXAMPLEROLEID0001",
        "created_at": "2025-01-01T00:00:00Z",
        "last_used_at": None,
        "service_linked": False,
        "trust_policy": trust(assume({"Service": "ec2.amazonaws.com"})),
        "attached_policy_arns": [],
        "inline_policy_keys": [],
    }
    r.update(kw)
    return r


def inventory(
    *,
    buckets=(),
    users=(),
    groups=(),
    roles=(),
    policies=None,
    account_pab=None,
    root=None,
) -> dict:
    """A clean account (no findings) unless the caller adds something."""
    pols = {
        ADMIN_ARN: {"name": "AdministratorAccess", "aws_managed": True, "document": ADMIN_DOC},
        READ_ARN: {"name": "ReadOnlyAccess", "aws_managed": True, "document": READ_DOC},
    }
    pols.update(policies or {})
    return {
        "schema_version": 1,
        "scanner_version": "aws-scanner/1.0.0",
        "account_id": ACCOUNT,
        "scanned_at": "2027-01-01T10:00:00Z",
        "partial": False,
        "coverage": [
            {"permission": "s3:GetBucketPolicy", "status": "ok", "feature": "Public bucket check"}
        ],
        "account": {
            "s3_public_access_block": dict(BLOCKED) if account_pab is None else account_pab,
            "root": root or {"mfa_active": True, "access_keys_active": False},
        },
        "buckets": list(buckets),
        "users": list(users),
        "groups": list(groups),
        "roles": list(roles),
        "policies": pols,
        "reach": [],
    }


def ids(findings: list[CloudFinding]) -> list[tuple[str, str, str | None]]:
    return [
        (f.rule_id, f.subject_arn.rsplit("/", 1)[-1].rsplit(":", 1)[-1], f.key_last4)
        for f in findings
    ]


def rule_ids(findings: list[CloudFinding]) -> list[str]:
    return sorted(f.rule_id for f in findings)


def only(findings: list[CloudFinding], rule_id: str) -> list[CloudFinding]:
    return [f for f in findings if f.rule_id == rule_id]


def unknown_rules(inv: dict) -> list[str]:
    return sorted({u.rule_id for u in evaluate_all(inv, now=NOW).unknowns})


# A whole account with one case per rule, as the synthetic account will have.
def full_inventory() -> dict:
    return inventory(
        account_pab=dict(OPEN),
        root={"mfa_active": False, "access_keys_active": True},
        buckets=[
            bucket("public-site", public_access_block=dict(OPEN), policy_is_public=True),
            bucket("half-open", public_access_block=dict(OPEN)),
            bucket("locked", versioning="Suspended", logging_enabled=False),
        ],
        users=[
            user(
                "ci-bot",
                attached_policy_arns=[ADMIN_ARN],
                access_keys=[
                    key("AB12", created=200, used=None),
                    key("CD34", created=120, used=1),
                ],
            ),
            user("alice", password_enabled=True, mfa_active=False, groups=["admins"]),
        ],
        groups=[
            {
                "name": "admins",
                "arn": f"arn:aws:iam::{ACCOUNT}:group/admins",
                "attached_policy_arns": [],
                "inline_policy_keys": ["group/admins/all"],
            },
        ],
        roles=[
            role("open-role", trust_policy=trust(assume({"AWS": "*"}))),
            role("partner", trust_policy=trust(assume({"AWS": f"arn:aws:iam::{OTHER}:root"}))),
            role("app", inline_policy_keys=["role/app/admin"]),
        ],
        policies={
            "group/admins/all": {"name": "all", "aws_managed": False, "document": ADMIN_DOC},
            "role/app/admin": {"name": "admin", "aws_managed": False, "document": ADMIN_DOC},
        },
    )


# ---------------------------------------------------------------- rules file


def test_rules_file_matches_engine_and_contract():
    assert CLOUD_AWS_VERSION == "1"
    assert (
        set(CLOUD_AWS_RULES)
        == set(SEVERITY_LOGIC)
        == {
            "AWS-S3-001",
            "AWS-S3-002",
            "AWS-S3-003",
            "AWS-S3-004",
            "AWS-IAM-001",
            "AWS-IAM-002",
            "AWS-IAM-003",
            "AWS-IAM-004",
            "AWS-IAM-005",
            "AWS-ROOT-001",
        }
    )
    for rule in CLOUD_AWS_RULES.values():
        assert rule.title and rule.description and rule.fix and rule.version == "1"


def test_clean_account_has_no_findings_and_no_unknowns():
    inv = inventory(buckets=[bucket("ok")], users=[user("bob")], roles=[role("svc")])
    res = evaluate_all(inv, now=NOW)
    assert res.findings == []
    assert res.unknowns == []


def test_full_account_answer_sheet():
    got = evaluate(full_inventory(), now=NOW)
    assert sorted(ids(got)) == sorted(
        [
            ("AWS-S3-001", "public-site", None),
            ("AWS-S3-002", "half-open", None),
            ("AWS-S3-003", "locked", None),
            ("AWS-S3-004", "locked", None),
            ("AWS-IAM-001", "ci-bot", None),
            ("AWS-IAM-001", "alice", None),
            ("AWS-IAM-001", "app", None),
            ("AWS-IAM-002", "open-role", None),
            ("AWS-IAM-002", "partner", None),
            ("AWS-IAM-003", "ci-bot", "AB12"),
            ("AWS-IAM-004", "ci-bot", "CD34"),
            ("AWS-IAM-005", "alice", None),
            ("AWS-ROOT-001", "root", None),
            ("AWS-ROOT-001", "root", None),
        ]
    )
    # The severity logic of every rule.
    sev = {(f.rule_id, f.subject_arn): f.severity for f in got}
    assert sev[("AWS-IAM-002", f"arn:aws:iam::{ACCOUNT}:role/open-role")] == "high"
    assert sev[("AWS-IAM-002", f"arn:aws:iam::{ACCOUNT}:role/partner")] == "medium"
    for f in got:
        assert f.title == CLOUD_AWS_RULES[f.rule_id].title
        assert f.fix == CLOUD_AWS_RULES[f.rule_id].fix
        assert f.rule_version == "1"
        if f.rule_id != "AWS-IAM-002":
            assert f.severity == SEVERITY_LOGIC[f.rule_id]
    assert len({f.dedup_subject for f in got}) == len(got)


# ---------------------------------------------------------------- S3


@pytest.mark.parametrize(
    ("bucket_kw", "account_pab", "fires"),
    [
        ({"policy_is_public": True, "public_access_block": dict(OPEN)}, dict(OPEN), True),
        ({"acl_public": True, "public_access_block": dict(OPEN)}, dict(OPEN), True),
        # Blocked at the bucket level.
        ({"policy_is_public": True}, dict(OPEN), False),
        # Blocked at the account level.
        ({"policy_is_public": True, "public_access_block": dict(OPEN)}, dict(BLOCKED), False),
        # A public policy is cut off by restrict_public_buckets alone...
        (
            {
                "policy_is_public": True,
                "public_access_block": {**OPEN, "restrict_public_buckets": True},
            },
            dict(OPEN),
            False,
        ),
        # ...but that does not stop a public ACL.
        (
            {"acl_public": True, "public_access_block": {**OPEN, "restrict_public_buckets": True}},
            dict(OPEN),
            True,
        ),
        # Not public at all.
        ({"public_access_block": dict(OPEN)}, dict(OPEN), False),
    ],
)
def test_s3_001_public_bucket(bucket_kw, account_pab, fires):
    inv = inventory(buckets=[bucket("b", **bucket_kw)], account_pab=account_pab)
    got = only(evaluate(inv, now=NOW), "AWS-S3-001")
    assert bool(got) is fires
    if fires:
        f = got[0]
        assert f.severity == "high" and f.subject_kind == "bucket"
        assert f.subject_arn == "arn:aws:s3:::b"
        assert f.details["exposed_via"] in (["policy"], ["acl"])


def test_s3_002_not_fully_blocked_and_not_when_public():
    half = {**BLOCKED, "block_public_acls": False}
    inv = inventory(
        buckets=[
            bucket("half", public_access_block=half),
            bucket("bucket-covers", public_access_block=dict(BLOCKED)),
        ],
        account_pab=half,
    )
    got = evaluate(inv, now=NOW)
    assert ids(only(got, "AWS-S3-002")) == [("AWS-S3-002", "half", None)]
    assert only(got, "AWS-S3-002")[0].severity == "medium"

    # Negative: the account blocks all four, so no bucket is S3-002.
    inv = inventory(buckets=[bucket("account-covers", public_access_block=dict(OPEN))])
    assert only(evaluate(inv, now=NOW), "AWS-S3-002") == []

    # A public bucket is S3-001 only, never S3-002 as well.
    inv = inventory(
        buckets=[bucket("pub", public_access_block=dict(OPEN), acl_public=True)],
        account_pab=dict(OPEN),
    )
    assert rule_ids(evaluate(inv, now=NOW)) == ["AWS-S3-001"]


def test_s3_throttled_bucket_is_surfaced_not_hidden():
    # A first scan that could read neither the public policy/ACL nor the block settings
    # (e.g. throttling) must not hide a possibly-public bucket: it gets a medium S3-002
    # attention finding flagged public_access=unknown, plus the S3-001 unknown so a later
    # partial scan cannot resolve any existing public finding as fixed.
    inv = inventory(
        buckets=[
            bucket("throttled", public_access_block=None, policy_is_public=None, acl_public=None)
        ],
    )
    inv["account"]["s3_public_access_block"] = None  # account PAB unreadable too
    res = evaluate_all(inv, now=NOW)
    s3_002 = only(res.findings, "AWS-S3-002")
    assert ids(s3_002) == [("AWS-S3-002", "throttled", None)]
    assert s3_002[0].severity == "medium"
    assert s3_002[0].details["public_access"] == "unknown"
    assert "AWS-S3-001" in {u.rule_id for u in res.unknowns}
    # A bucket known NOT public but with unreadable block settings stays a plain unknown.
    inv2 = inventory(buckets=[bucket("safe", public_access_block=None)])
    inv2["account"]["s3_public_access_block"] = None
    res2 = evaluate_all(inv2, now=NOW)
    assert only(res2.findings, "AWS-S3-002") == []
    assert "AWS-S3-002" in {u.rule_id for u in res2.unknowns}


@pytest.mark.parametrize(
    ("versioning", "fires"), [("Suspended", True), ("Disabled", True), ("Enabled", False)]
)
def test_s3_003_versioning(versioning, fires):
    got = only(
        evaluate(inventory(buckets=[bucket("b", versioning=versioning)]), now=NOW), "AWS-S3-003"
    )
    assert bool(got) is fires
    if fires:
        assert got[0].severity == "low" and got[0].details == {"versioning": versioning}


@pytest.mark.parametrize(("logging", "fires"), [(False, True), (True, False)])
def test_s3_004_access_logging(logging, fires):
    got = only(
        evaluate(inventory(buckets=[bucket("b", logging_enabled=logging)]), now=NOW), "AWS-S3-004"
    )
    assert bool(got) is fires


# ---------------------------------------------------------------- IAM-001 admin


def test_iam_001_user_attached_admin():
    inv = inventory(users=[user("u", attached_policy_arns=[ADMIN_ARN])])
    (f,) = only(evaluate(inv, now=NOW), "AWS-IAM-001")
    assert f.subject_kind == "user" and f.severity == "high"
    assert f.details["conditional"] is False
    assert f.details["grants"] == [
        {
            "policy_key": ADMIN_ARN,
            "policy_name": "AdministratorAccess",
            "aws_managed": True,
            "kind": "attached",
            "via": "user",
            "conditional": False,
        }
    ]


def test_iam_001_negative_read_only():
    inv = inventory(
        users=[user("u", attached_policy_arns=[READ_ARN])],
        roles=[role("r", attached_policy_arns=[READ_ARN])],
    )
    assert only(evaluate(inv, now=NOW), "AWS-IAM-001") == []


def test_iam_001_group_inheritance():
    group = {
        "name": "ops",
        "arn": f"arn:aws:iam::{ACCOUNT}:group/ops",
        "attached_policy_arns": [ADMIN_ARN],
        "inline_policy_keys": [],
    }
    inv = inventory(users=[user("in", groups=["ops"]), user("out")], groups=[group])
    got = only(evaluate(inv, now=NOW), "AWS-IAM-001")
    assert ids(got) == [("AWS-IAM-001", "in", None)]
    assert got[0].details["grants"][0]["via"] == "group:ops"


def test_iam_001_role_inline_admin_and_service_linked_skipped():
    inv = inventory(
        roles=[
            role("app", inline_policy_keys=["role/app/admin"]),
            role("AWSServiceRoleForX", service_linked=True, attached_policy_arns=[ADMIN_ARN]),
        ],
        policies={"role/app/admin": {"name": "admin", "aws_managed": False, "document": ADMIN_DOC}},
    )
    got = only(evaluate(inv, now=NOW), "AWS-IAM-001")
    assert ids(got) == [("AWS-IAM-001", "app", None)]
    assert got[0].subject_kind == "role"
    assert got[0].details["grants"][0]["kind"] == "inline"


def test_iam_001_conditional_admin():
    conditional = doc(
        {
            "Effect": "Allow",
            "Action": ["*"],
            "Resource": ["*"],
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }
    )
    inv = inventory(
        users=[user("u", inline_policy_keys=["user/u/mfa-admin"])],
        policies={
            "user/u/mfa-admin": {"name": "mfa-admin", "aws_managed": False, "document": conditional}
        },
    )
    (f,) = only(evaluate(inv, now=NOW), "AWS-IAM-001")
    assert f.details["conditional"] is True
    assert f.details["grants"][0]["conditional"] is True


@pytest.mark.parametrize(
    ("statement", "admin"),
    [
        ({"Effect": "Allow", "Action": "*", "Resource": "*"}, True),
        ({"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}, True),
        ({"Effect": "Allow", "Action": ["s3:*", "*"], "Resource": "*"}, True),
        ({"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"IpAddress": {}}}, True),
        ({"Effect": "Allow", "NotAction": "iam:*", "Action": "*", "Resource": "*"}, False),
        ({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}, False),
        ({"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::b/*"}, False),
        ({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}, False),
        ({"Effect": "Deny", "Action": "*", "Resource": "*"}, False),
    ],
)
def test_policy_grants_full_admin(statement, admin):
    assert policy_grants_full_admin(doc(statement)) is admin
    # A single statement object (not a list) and a JSON string read the same.
    assert policy_grants_full_admin({"Statement": statement}) is admin
    assert policy_grants_full_admin(json.dumps(doc(statement))) is admin


def test_policy_grants_full_admin_unreadable():
    assert policy_grants_full_admin(None) is False
    assert policy_grants_full_admin("not json") is False
    assert policy_grants_full_admin({}) is False


# ---------------------------------------------------------------- IAM-002 trust


@pytest.mark.parametrize(
    ("statement", "severity"),
    [
        (assume("*"), "high"),
        (assume({"AWS": "*"}), "high"),
        (assume({"AWS": ["*"]}), "high"),
        (assume({"AWS": f"arn:aws:iam::{OTHER}:root"}), "medium"),
        (assume({"AWS": OTHER}), "medium"),
        (assume({"AWS": f"arn:aws:iam::{OTHER}:role/deployer"}), "medium"),
        (
            assume(
                {"AWS": f"arn:aws:iam::{OTHER}:root"},
                {"StringEquals": {"sts:ExternalId": "ds-0123456789abcdef0123456789abcdef"}},
            ),
            None,
        ),
        (
            assume(
                {"AWS": f"arn:aws:iam::{OTHER}:root"},
                {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}},
            ),
            "medium",
        ),
        (assume({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}), None),
        (assume({"AWS": f"arn:aws:iam::{ACCOUNT}:role/admin"}), None),
        (assume({"Service": "lambda.amazonaws.com"}), None),
        (
            {
                "Effect": "Allow",
                "Principal": {"Federated": "cognito-identity.amazonaws.com"},
                "Action": "sts:AssumeRoleWithWebIdentity",
            },
            None,
        ),
        ({"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"}, None),
        ({"Effect": "Allow", "Principal": "*", "Action": "sts:TagSession"}, None),
        ({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:*"}, "high"),
    ],
)
def test_trust_risk(statement, severity):
    got, evidence = trust_risk(trust(statement), ACCOUNT)
    assert got == severity
    if severity:
        assert evidence["principals"]


def test_trust_risk_anyone_beats_other_account_and_hides_condition_values():
    policy = trust(
        assume({"AWS": f"arn:aws:iam::{OTHER}:root"}),
        assume({"AWS": "*"}, {"StringEquals": {"sts:ExternalId": "ds-secretvalue"}}),
    )
    severity, evidence = trust_risk(policy, ACCOUNT)
    assert severity == "high"
    assert [p["reason"] for p in evidence["principals"]] == ["anyone", "other_account"]
    assert "ds-secretvalue" not in json.dumps(evidence)
    assert evidence["principals"][0]["condition_keys"] == ["StringEquals sts:ExternalId"]


def test_iam_002_role_findings():
    inv = inventory(
        roles=[
            role("open", trust_policy=trust(assume({"AWS": "*"}))),
            role("partner", trust_policy=trust(assume({"AWS": f"arn:aws:iam::{OTHER}:root"}))),
            role("ok"),
        ]
    )
    got = only(evaluate(inv, now=NOW), "AWS-IAM-002")
    assert [(f.subject_arn.rsplit("/", 1)[-1], f.severity) for f in got] == [
        ("open", "high"),
        ("partner", "medium"),
    ]
    assert got[1].details["principals"][0]["account_id"] == OTHER


# ---------------------------------------------------------------- keys IAM-003 / IAM-004


@pytest.mark.parametrize(
    ("k", "expected"),
    [
        # Never used: 91 days old fires IAM-003, 89 days old fires nothing.
        (key("AAAA", created=91, used=None), "AWS-IAM-003"),
        (key("AAAA", created=89, used=None), None),
        # Used: last use 91 days ago fires IAM-003 (not IAM-004 too); 89 days ago, old key -> IAM-004.
        (key("AAAA", created=400, used=91), "AWS-IAM-003"),
        (key("AAAA", created=400, used=89), "AWS-IAM-004"),
        # Old key, used recently: IAM-004. Young key used today: nothing.
        (key("AAAA", created=91, used=0), "AWS-IAM-004"),
        (key("AAAA", created=89, used=0), None),
        # Inactive keys are never findings.
        (key("AAAA", created=400, used=None, status="Inactive"), None),
        (key("AAAA", created=400, used=300, status="Inactive"), None),
    ],
)
def test_access_key_rules_and_90_day_boundaries(k, expected):
    got = [
        f
        for f in evaluate(inventory(users=[user("u", access_keys=[k])]), now=NOW)
        if f.rule_id in ("AWS-IAM-003", "AWS-IAM-004")
    ]
    assert [f.rule_id for f in got] == ([expected] if expected else [])
    if expected:
        f = got[0]
        assert f.key_last4 == "AAAA" and f.subject_kind == "user"
        assert f.dedup_subject == f"{expected}\x00arn:aws:iam::{ACCOUNT}:user/u\x00AAAA"
        assert f.severity == ("medium" if expected == "AWS-IAM-003" else "low")


def test_access_key_findings_per_key():
    u = user(
        "u", access_keys=[key("AAAA", created=200, used=None), key("BBBB", created=200, used=1)]
    )
    got = evaluate(inventory(users=[u]), now=NOW)
    assert ids(got) == [("AWS-IAM-003", "u", "AAAA"), ("AWS-IAM-004", "u", "BBBB")]
    assert got[0].details["never_used"] is True and got[0].details["age_days"] == 200


# ---------------------------------------------------------------- IAM-005 and root


@pytest.mark.parametrize(
    ("password", "mfa", "fires"),
    [(True, False, True), (True, True, False), (False, False, False)],
)
def test_iam_005_console_without_mfa(password, mfa, fires):
    inv = inventory(users=[user("u", password_enabled=password, mfa_active=mfa)])
    got = only(evaluate(inv, now=NOW), "AWS-IAM-005")
    assert bool(got) is fires
    if fires:
        assert got[0].severity == "medium"


def test_root_001_once_per_problem():
    inv = inventory(root={"mfa_active": False, "access_keys_active": True})
    got = only(evaluate(inv, now=NOW), "AWS-ROOT-001")
    assert sorted(f.details["problem"] for f in got) == ["access_keys", "no_mfa"]
    assert {f.subject_arn for f in got} == {f"arn:aws:iam::{ACCOUNT}:root"}
    assert len({f.dedup_subject for f in got}) == 2
    assert all(f.severity == "high" and f.subject_kind == "account" for f in got)

    only_keys = inventory(root={"mfa_active": True, "access_keys_active": True})
    assert [f.details["problem"] for f in evaluate(only_keys, now=NOW)] == ["access_keys"]
    assert evaluate(inventory(), now=NOW) == []


# ---------------------------------------------------------------- null means unknown


def test_null_bucket_values_surface_public_uncertainty():
    # Nothing that decides the bucket's public access could be read, and the account does
    # not block public access (account PAB is OPEN), so the bucket could be public: it is
    # surfaced as a medium S3-002 finding (public_access unknown), never hidden. Other
    # unreadable checks (versioning, logging, and S3-001 itself) stay unknowns.
    inv = inventory(
        buckets=[
            bucket(
                "b",
                public_access_block=None,
                policy_is_public=None,
                acl_public=None,
                versioning=None,
                logging_enabled=None,
            )
        ],
        account_pab=dict(OPEN),
    )
    res = evaluate_all(inv, now=NOW)
    assert ids(res.findings) == [("AWS-S3-002", "b", None)]
    assert res.findings[0].details["public_access"] == "unknown"
    assert unknown_rules(inv) == ["AWS-S3-001", "AWS-S3-003", "AWS-S3-004"]


def test_known_values_still_decide_next_to_nulls():
    # The account blocks everything: an unknown bucket-level block changes nothing.
    inv = inventory(buckets=[bucket("b", public_access_block=None, policy_is_public=True)])
    res = evaluate_all(inv, now=NOW)
    assert res.findings == [] and res.unknowns == []
    # Public ACL known, account block not read and bucket block open: can't tell.
    inv = inventory(
        buckets=[bucket("b", public_access_block=dict(OPEN), acl_public=True)],
    )
    inv["account"]["s3_public_access_block"] = None
    res = evaluate_all(inv, now=NOW)
    assert only(res.findings, "AWS-S3-001") == []
    assert "AWS-S3-001" in {u.rule_id for u in res.unknowns}


def test_null_identity_values_never_fire():
    inv = inventory(
        users=[
            user(
                "u",
                password_enabled=True,
                mfa_active=None,
                groups=None,
                attached_policy_arns=None,
                access_keys=None,
            ),
            user("missing-policy", inline_policy_keys=["user/missing-policy/p"]),
        ],
        roles=[role("r", trust_policy=None, service_linked=None, attached_policy_arns=[ADMIN_ARN])],
        root={"mfa_active": None, "access_keys_active": None},
    )
    res = evaluate_all(inv, now=NOW)
    assert res.findings == []
    assert sorted(
        {(u.rule_id, (u.subject_arn or "").rsplit("/", 1)[-1]) for u in res.unknowns}
    ) == [
        ("AWS-IAM-001", "missing-policy"),
        ("AWS-IAM-001", "r"),
        ("AWS-IAM-001", "u"),
        ("AWS-IAM-002", "r"),
        ("AWS-IAM-003", "u"),
        ("AWS-IAM-004", "u"),
        ("AWS-IAM-005", "u"),
        ("AWS-ROOT-001", f"arn:aws:iam::{ACCOUNT}:root"),
    ]


def test_null_key_fields_never_fire():
    k = key("AAAA", created=400, used=None)
    k["created_at"] = None
    missing = key("BBBB", created=400, used=None)
    del missing["last_used_at"]  # field not read at all
    no_status = key("CCCC", created=400, used=None)
    no_status["status"] = None
    inv = inventory(users=[user("u", access_keys=[k, missing, no_status])])
    res = evaluate_all(inv, now=NOW)
    assert res.findings == []
    assert sorted({u.key_last4 for u in res.unknowns}) == ["AAAA", "BBBB", "CCCC"]


def test_known_admin_fires_even_when_another_policy_is_unknown():
    inv = inventory(users=[user("u", attached_policy_arns=[ADMIN_ARN], groups=None)])
    assert rule_ids(evaluate(inv, now=NOW)) == ["AWS-IAM-001"]


def test_service_linked_from_arn_path_when_flag_not_read():
    r = role("AWSServiceRoleForSupport", service_linked=None, attached_policy_arns=[ADMIN_ARN])
    r["arn"] = (
        f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport"
    )
    res = evaluate_all(inventory(roles=[r]), now=NOW)
    assert res.findings == [] and res.unknowns == []


# ---------------------------------------------------------------- determinism and safety


def test_deterministic_order():
    inv = full_inventory()
    first = evaluate(inv, now=NOW)
    assert evaluate(copy.deepcopy(inv), now=NOW) == first
    # Input order doesn't matter either.
    shuffled = copy.deepcopy(inv)
    for k in ("buckets", "users", "roles"):
        shuffled[k].reverse()
    assert evaluate(shuffled, now=NOW) == first
    sev = [f.severity for f in first]
    assert sev == sorted(sev, key=["high", "medium", "low"].index)


def test_evaluate_does_not_change_the_inventory():
    inv = full_inventory()
    before = copy.deepcopy(inv)
    evaluate(inv, now=NOW)
    assert inv == before


def test_details_hold_no_full_access_key_id():
    inv = full_inventory()
    # Even if a scanner bug put a full key id next to the last 4.
    for k in inv["users"][0]["access_keys"]:
        k["key_id"] = "AKIAIOSFODNN7EX" + k["key_id_last4"][:1] + k["key_id_last4"]
    assert FULL_KEY.search(json.dumps(inv))
    for f in evaluate(inv, now=NOW):
        text = json.dumps(f.details) + f.dedup_subject + f.subject_arn + (f.key_last4 or "")
        assert not FULL_KEY.search(text), f.rule_id
        assert "Statement" not in json.dumps(f.details)  # no policy documents
        if f.key_last4 is not None:
            assert len(f.key_last4) == 4


def test_findings_are_frozen():
    f = evaluate(full_inventory(), now=NOW)[0]
    with pytest.raises(AttributeError):
        f.severity = "low"  # type: ignore[misc]
