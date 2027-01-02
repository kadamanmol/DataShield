"""Cloud rules v2 (app.rules.cloud_aws): RDS, KMS, CloudTrail and the ACCESS rules over the
effective access engine's rows. Pure; inventories are schema_version 2 dicts built here."""

import copy
from datetime import UTC, datetime

import pytest

from app.cloud.access import effective_reach
from app.rules.catalog import (
    CLOUD_AWS_RULES,
    CLOUD_AWS_V2_RULES,
    CLOUD_AWS_V2_VERSION,
    CLOUD_AWS_VERSION,
)
from app.rules.cloud_aws import SEVERITY_LOGIC, SEVERITY_LOGIC_V2, evaluate, evaluate_all

NOW = datetime(2027, 1, 1, 10, 0, tzinfo=UTC)
A = "111122223333"
B = "444455556666"
ROOT = f"arn:aws:iam::{A}:root"
KEY = f"arn:aws:kms:ap-south-1:{A}:key/k1"
DB = f"arn:aws:rds:ap-south-1:{A}:db:db1"
TRAIL = f"arn:aws:cloudtrail:us-east-1:{A}:trail/main"
BLOCKED = dict.fromkeys(
    ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"),
    True,
)
OPEN = dict.fromkeys(BLOCKED, False)
NEW_RULES = {
    "AWS-RDS-001",
    "AWS-RDS-002",
    "AWS-RDS-003",
    "AWS-KMS-001",
    "AWS-KMS-002",
    "AWS-CT-001",
    "AWS-CT-002",
    "AWS-ACCESS-001",
    "AWS-ACCESS-002",
}


def doc(*sts):
    return {"Version": "2012-10-17", "Statement": list(sts)}


def public_policy(bucket, **kw):
    return doc(
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            **kw,
        }
    )


def bucket(name, *, policy=None, pab=None, public=False, **kw):
    b = {
        "name": name,
        "arn": f"arn:aws:s3:::{name}",
        "region": "ap-south-1",
        "created_at": "2025-01-01T00:00:00Z",
        "public_access_block": dict(pab if pab is not None else BLOCKED),
        "policy_is_public": public,
        "acl_public": False,
        "encryption": {"algorithm": "AES256", "kms_key_id": None},
        "versioning": "Enabled",
        "logging_enabled": True,
        "tags": {},
        "errors": [],
        "policy": policy,
        "kms_key_arn": None,
    }
    b.update(kw)
    return b


def db(**kw):
    d = {
        "id": "db1",
        "arn": DB,
        "region": "ap-south-1",
        "engine": "postgres",
        "publicly_accessible": False,
        "storage_encrypted": True,
        "kms_key_arn": None,
        "backup_retention_days": 7,
        "deletion_protection": False,
        "iam_auth_enabled": False,
        "tags": {},
        "errors": [],
    }
    d.update(kw)
    return d


def key(**kw):
    k = {
        "arn": KEY,
        "id": "k1",
        "region": "ap-south-1",
        "manager": "CUSTOMER",
        "state": "Enabled",
        "rotation_enabled": True,
        "aliases": ["alias/app"],
        "policy": doc(
            {"Effect": "Allow", "Principal": {"AWS": ROOT}, "Action": "kms:*", "Resource": "*"}
        ),
        "errors": [],
    }
    k.update(kw)
    return k


def trail(**kw):
    t = {
        "name": "main",
        "arn": TRAIL,
        "home_region": "us-east-1",
        "is_multi_region": True,
        "is_logging": True,
        "log_file_validation": True,
        "kms_key_arn": None,
        "s3_bucket_name": "trail-logs",
        "has_management_events": True,
    }
    t.update(kw)
    return t


def inventory(**kw):
    inv = {
        "schema_version": 2,
        "scanner_version": "aws-scanner/2.0.0",
        "account_id": A,
        "scanned_at": "2027-01-01T10:00:00Z",
        "partial": False,
        "coverage": [],
        "regions": ["ap-south-1", "us-east-1"],
        "account": {
            "s3_public_access_block": dict(OPEN),
            "root": {"mfa_active": True, "access_keys_active": False},
        },
        "buckets": [],
        "users": [],
        "groups": [],
        "roles": [],
        "policies": {},
        "organization": None,
        "rds_instances": [db()],
        "kms_keys": [key()],
        "trails": [trail()],
    }
    inv.update(kw)
    return inv


def run(inv, *, with_reach=False):
    inv = copy.deepcopy(inv)
    reach = effective_reach(inv) if with_reach else None
    return evaluate_all(inv, now=NOW, reach=reach)


def fired(inv, rule_id, **kw):
    return [f for f in run(inv, **kw).findings if f.rule_id == rule_id]


def unknown(inv, rule_id, **kw):
    return [u for u in run(inv, **kw).unknowns if u.rule_id == rule_id]


# ---------------------------------------------------------------- rules file


def test_rules_v2_file_keeps_v1_and_adds_the_new_rules():
    assert (CLOUD_AWS_VERSION, CLOUD_AWS_V2_VERSION) == ("1", "2")
    assert set(CLOUD_AWS_V2_RULES) == set(SEVERITY_LOGIC_V2) == set(SEVERITY_LOGIC) | NEW_RULES
    for rule_id, rule in CLOUD_AWS_RULES.items():
        assert CLOUD_AWS_V2_RULES[rule_id] == rule
    for rule_id in NEW_RULES:
        rule = CLOUD_AWS_V2_RULES[rule_id]
        assert rule.version == "2" and rule.title and rule.description and rule.fix
        assert rule.severity == SEVERITY_LOGIC_V2[rule_id]


def test_clean_v2_account_has_no_findings_and_no_unknowns():
    res = run(inventory(buckets=[bucket("ok")]), with_reach=True)
    assert res.findings == [] and res.unknowns == []


# ---------------------------------------------------------------- RDS


@pytest.mark.parametrize(
    ("field", "value", "rule_id", "severity"),
    [
        ("publicly_accessible", True, "AWS-RDS-001", "high"),
        ("storage_encrypted", False, "AWS-RDS-002", "medium"),
        ("backup_retention_days", 0, "AWS-RDS-003", "medium"),
    ],
)
def test_rds_rules(field, value, rule_id, severity):
    got = fired(inventory(rds_instances=[db(**{field: value})]), rule_id)
    assert [(f.subject_arn, f.subject_kind, f.severity) for f in got] == [
        (DB, "database", severity)
    ]
    assert got[0].details[field] == value
    assert fired(inventory(), rule_id) == []
    # null means not read: no finding, an unknown instead.
    inv = inventory(rds_instances=[db(**{field: None})])
    assert fired(inv, rule_id) == [] and unknown(inv, rule_id)


def test_rds_backups_kept_a_day_is_fine():
    assert fired(inventory(rds_instances=[db(backup_retention_days=1)]), "AWS-RDS-003") == []


def test_rds_list_not_read():
    inv = inventory(rds_instances=None)
    assert {u.rule_id for u in run(inv).unknowns} == {"AWS-RDS-001", "AWS-RDS-002", "AWS-RDS-003"}


# ---------------------------------------------------------------- KMS


def test_kms_rotation_off():
    got = fired(inventory(kms_keys=[key(rotation_enabled=False)]), "AWS-KMS-001")
    assert [(f.subject_arn, f.subject_kind, f.severity) for f in got] == [(KEY, "key", "low")]


@pytest.mark.parametrize(
    "kw",
    [
        {"rotation_enabled": True},
        {"rotation_enabled": False, "state": "Disabled"},
        {"rotation_enabled": False, "state": "PendingDeletion"},
        {"rotation_enabled": None, "manager": "AWS", "policy": None},
    ],
)
def test_kms_rotation_negative(kw):
    inv = inventory(kms_keys=[key(**kw)])
    assert fired(inv, "AWS-KMS-001") == []
    assert unknown(inv, "AWS-KMS-001") == []


def test_kms_rotation_unknown():
    assert unknown(inventory(kms_keys=[key(rotation_enabled=None)]), "AWS-KMS-001")
    assert unknown(inventory(kms_keys=[key(state=None)]), "AWS-KMS-001")


@pytest.mark.parametrize(
    "principal", ["*", {"AWS": "*"}, {"AWS": ["arn:aws:iam::444455556666:root", "*"]}]
)
def test_kms_key_usable_by_anyone(principal):
    policy = doc(
        {
            "Sid": "Open",
            "Effect": "Allow",
            "Principal": principal,
            "Action": "kms:Decrypt",
            "Resource": "*",
        }
    )
    got = fired(inventory(kms_keys=[key(policy=policy)]), "AWS-KMS-002")
    assert [(f.subject_arn, f.severity) for f in got] == [(KEY, "high")]
    assert got[0].details["statements"] == [
        {"sid": "Open", "principal": "*", "actions": ["kms:Decrypt"], "not_action": False}
    ]


@pytest.mark.parametrize(
    "statement",
    [
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "kms:Decrypt",
            "Resource": "*",
            "Condition": {"StringEquals": {"kms:CallerAccount": A}},
        },
        {"Effect": "Deny", "Principal": "*", "Action": "kms:*", "Resource": "*"},
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{B}:root"},
            "Action": "kms:*",
            "Resource": "*",
        },
        {
            "Effect": "Allow",
            "Principal": {"Service": "logs.amazonaws.com"},
            "Action": "kms:*",
            "Resource": "*",
        },
    ],
)
def test_kms_key_not_open(statement):
    assert fired(inventory(kms_keys=[key(policy=doc(statement))]), "AWS-KMS-002") == []


def test_kms_key_policy_unknown_and_condition_value_never_stored():
    inv = inventory(kms_keys=[key(policy=None)])
    assert fired(inv, "AWS-KMS-002") == [] and unknown(inv, "AWS-KMS-002")
    secret = "ds-0123456789abcdef"
    policy = doc(
        {"Effect": "Allow", "Principal": "*", "Action": "kms:*", "Resource": "*"},
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "kms:*",
            "Resource": "*",
            "Condition": {"StringEquals": {"sts:ExternalId": secret}},
        },
    )
    got = fired(inventory(kms_keys=[key(policy=policy)]), "AWS-KMS-002")
    assert len(got) == 1 and secret not in repr(got[0].details)


# ---------------------------------------------------------------- CloudTrail


@pytest.mark.parametrize(
    "trails",
    [
        [],
        [trail(is_multi_region=False)],
        [trail(is_logging=False)],
        [trail(has_management_events=False)],
        [trail(is_multi_region=False), trail(name="b", arn=TRAIL + "-b", is_logging=False)],
    ],
)
def test_no_trail_records_all_regions(trails):
    got = fired(inventory(trails=trails), "AWS-CT-001")
    assert [(f.subject_arn, f.subject_kind, f.severity) for f in got] == [(ROOT, "account", "high")]


def test_one_good_trail_is_enough():
    trails = [trail(is_multi_region=False, name="x", arn=TRAIL + "-x"), trail()]
    assert fired(inventory(trails=trails), "AWS-CT-001") == []


def test_trail_unknowns():
    inv = inventory(trails=[trail(is_logging=None)])
    assert fired(inv, "AWS-CT-001") == [] and unknown(inv, "AWS-CT-001")
    assert unknown(inventory(trails=None), "AWS-CT-001")


def test_trail_validation_off():
    got = fired(inventory(trails=[trail(log_file_validation=False)]), "AWS-CT-002")
    assert [(f.subject_arn, f.subject_kind, f.severity) for f in got] == [(TRAIL, "trail", "low")]
    # Not logging: no finding. Validation on: no finding. Unknown: not a finding.
    assert (
        fired(inventory(trails=[trail(log_file_validation=False, is_logging=False)]), "AWS-CT-002")
        == []
    )
    assert fired(inventory(), "AWS-CT-002") == []
    inv = inventory(trails=[trail(log_file_validation=None)])
    assert fired(inv, "AWS-CT-002") == [] and unknown(inv, "AWS-CT-002")


def test_trail_listed_twice_is_one_finding():
    got = fired(inventory(trails=[trail(log_file_validation=False)] * 2), "AWS-CT-002")
    assert len(got) == 1


# ---------------------------------------------------------------- v1 unchanged


def test_schema_v1_gets_no_v2_rules_and_no_unknowns():
    inv = inventory(
        schema_version=1,
        rds_instances=[db(publicly_accessible=True)],
        trails=[],
        kms_keys=[key(rotation_enabled=False)],
    )
    res = run(inv)
    assert not {f.rule_id for f in res.findings} & NEW_RULES
    assert not {u.rule_id for u in res.unknowns} & NEW_RULES
    # Without reach, the same v2 inventory gets no ACCESS rules.
    v2 = inventory(buckets=[bucket("site", policy=public_policy("site"), pab=OPEN, public=True)])
    assert {f.rule_id for f in run(v2).findings} == {"AWS-S3-001"}


def test_v1_signature_still_works():
    inv = inventory(schema_version=1)
    assert evaluate(inv, now=NOW) == evaluate(inv, now=NOW, reach=None) == []


# ---------------------------------------------------------------- ACCESS rules


def test_access_001_replaces_s3_001_for_the_same_bucket():
    inv = inventory(
        buckets=[
            bucket("site", policy=public_policy("site"), pab=OPEN, public=True),
            bucket("acl", pab=OPEN, acl_public=True),
        ]
    )
    without = {(f.rule_id, f.subject_arn) for f in run(inv).findings}
    assert ("AWS-S3-001", "arn:aws:s3:::site") in without
    got = run(inv, with_reach=True)
    ids = {(f.rule_id, f.subject_arn) for f in got.findings}
    assert ("AWS-ACCESS-001", "arn:aws:s3:::site") in ids
    assert ("AWS-S3-001", "arn:aws:s3:::site") not in ids
    assert ("AWS-S3-002", "arn:aws:s3:::site") not in ids
    # A public ACL is not in the engine: AWS-S3-001 stays for that bucket.
    assert ("AWS-S3-001", "arn:aws:s3:::acl") in ids
    f = next(f for f in got.findings if f.rule_id == "AWS-ACCESS-001")
    assert (f.severity, f.subject_kind) == ("high", "bucket")
    assert f.details["via"] == ["bucket_policy"] and f.details["confidence"] == "effective"
    assert f.details["limits"]["scp"] == "not_available"


def test_access_001_not_for_conditional_public_grant():
    policy = public_policy("site", Condition={"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}})
    inv = inventory(buckets=[bucket("site", policy=policy, pab=OPEN, public=True)])
    ids = {f.rule_id for f in run(inv, with_reach=True).findings}
    assert "AWS-ACCESS-001" not in ids and "AWS-S3-001" in ids


def test_access_001_not_when_public_policy_is_restricted():
    inv = inventory(buckets=[bucket("site", policy=public_policy("site"), public=True)])
    assert fired(inv, "AWS-ACCESS-001", with_reach=True) == []
    inv = inventory(
        buckets=[bucket("site", policy=public_policy("site"), pab=OPEN, public=True)],
        account={
            "s3_public_access_block": dict(BLOCKED),
            "root": {"mfa_active": True, "access_keys_active": False},
        },
    )
    assert fired(inv, "AWS-ACCESS-001", with_reach=True) == []
    inv = inventory(
        buckets=[bucket("site", policy=public_policy("site"), pab=None, public=True)],
        account={
            "s3_public_access_block": None,
            "root": {"mfa_active": True, "access_keys_active": False},
        },
    )
    inv["buckets"][0]["public_access_block"] = None
    assert fired(inv, "AWS-ACCESS-001", with_reach=True) == []
    assert unknown(inv, "AWS-ACCESS-001", with_reach=True)


def test_access_001_write_only_is_not_read():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:PutObject",
            "Resource": "arn:aws:s3:::drop/*",
        }
    )
    inv = inventory(buckets=[bucket("drop", policy=policy, pab=OPEN)])
    assert fired(inv, "AWS-ACCESS-001", with_reach=True) == []


def test_access_002_other_account_reads():
    # The whole other account is trusted (root), so the cross-account read is a clean allow.
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{B}:root"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::shared/*",
        }
    )
    inv = inventory(buckets=[bucket("shared", policy=policy)])
    got = fired(inv, "AWS-ACCESS-002", with_reach=True)
    assert [(f.subject_arn, f.severity) for f in got] == [("arn:aws:s3:::shared", "medium")]
    assert got[0].details["accounts"][0]["account_id"] == B
    assert got[0].details["accounts"][0]["principal_arn"] == f"arn:aws:iam::{B}:root"
    assert got[0].details["conditional"] is False
    assert fired(inv, "AWS-ACCESS-002") == []  # no reach, no ACCESS rules


def test_access_002_specific_external_role_is_conditional():
    # A grant to only one role of the other account still fires AWS-ACCESS-002, but the
    # finding is marked conditional: we cannot say the whole account has access.
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{B}:role/partner"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::shared/*",
        }
    )
    inv = inventory(buckets=[bucket("shared", policy=policy)])
    got = fired(inv, "AWS-ACCESS-002", with_reach=True)
    assert [(f.subject_arn, f.severity) for f in got] == [("arn:aws:s3:::shared", "medium")]
    assert got[0].details["accounts"][0]["account_id"] == B
    assert got[0].details["conditional"] is True


def test_access_002_negative_cases():
    write_only = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": B},
            "Action": "s3:PutObject",
            "Resource": "arn:aws:s3:::shared/*",
        }
    )
    assert (
        fired(
            inventory(buckets=[bucket("shared", policy=write_only)]),
            "AWS-ACCESS-002",
            with_reach=True,
        )
        == []
    )
    own = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": ROOT},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::shared/*",
        }
    )
    assert (
        fired(inventory(buckets=[bucket("shared", policy=own)]), "AWS-ACCESS-002", with_reach=True)
        == []
    )


def test_access_rules_take_row_dicts_too():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": B},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::shared/*",
        }
    )
    inv = inventory(buckets=[bucket("shared", policy=policy)])
    rows = [r.to_dict() for r in effective_reach(inv)]
    assert [f.rule_id for f in evaluate(inv, now=NOW, reach=rows)] == ["AWS-ACCESS-002"]


# ---------------------------------------------------------------- all together


def test_full_v2_account():
    cross = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": B},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::shared/*",
        }
    )
    inv = inventory(
        buckets=[
            bucket("site", policy=public_policy("site"), pab=OPEN, public=True),
            bucket("shared", policy=cross),
        ],
        rds_instances=[
            db(publicly_accessible=True, storage_encrypted=False, backup_retention_days=0)
        ],
        kms_keys=[
            key(
                rotation_enabled=False,
                policy=doc(
                    {"Effect": "Allow", "Principal": "*", "Action": "kms:*", "Resource": "*"}
                ),
            )
        ],
        trails=[trail(is_multi_region=False, log_file_validation=False)],
    )
    got = evaluate(inv, now=NOW, reach=effective_reach(inv))
    assert [(f.rule_id, f.subject_arn) for f in got] == [
        ("AWS-ACCESS-001", "arn:aws:s3:::site"),
        ("AWS-CT-001", ROOT),
        ("AWS-KMS-002", KEY),
        ("AWS-RDS-001", DB),
        ("AWS-ACCESS-002", "arn:aws:s3:::shared"),
        ("AWS-RDS-002", DB),
        ("AWS-RDS-003", DB),
        ("AWS-CT-002", TRAIL),
        ("AWS-KMS-001", KEY),
    ]
    assert len({f.dedup_subject for f in got}) == len(got)
    for f in got:
        assert f.title == CLOUD_AWS_V2_RULES[f.rule_id].title
        assert f.rule_version == "2"
        assert f.severity == SEVERITY_LOGIC_V2[f.rule_id]
