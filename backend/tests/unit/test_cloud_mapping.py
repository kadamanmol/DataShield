"""Pure pieces of the cloud backend (app.cloud.mapping, app.cloud.connect, app.cloud.schemas):
inventory -> exposure rows, keys, reconciliation decisions, summaries, sanitised errors,
input validation and the verify step with fake or moto sessions.

No database: runs with `pytest --noconftest tests/unit`. The database side (upserts, RLS,
API, worker) is in tests/test_cloud_*.py.
"""

import copy
import json
import re
import time
import uuid

import pytest
from moto import mock_aws
from pydantic import ValidationError

from app.cloud import mapping
from app.cloud.aws import AccountMismatchError, AwsAccessError
from app.cloud.connect import scan_error, verify_account
from app.cloud.schemas import CloudAccountCreate, CloudAccountUpdate
from app.rules.cloud_aws import Unknown, evaluate, evaluate_all
from tests.unit.cloud.frozen import answer_sheet_v1, inventory_v1
from tests.unit.cloud.synthetic import load_build_account

ORG = uuid.UUID("00000000-0000-4000-8000-000000000001")
OTHER_ORG = uuid.UUID("00000000-0000-4000-8000-000000000002")
ACCOUNT = uuid.UUID("00000000-0000-4000-8000-0000000000aa")
AWS_ACCOUNT = "123456789012"
FULL_KEY = re.compile(r"(AKIA|ASIA)[A-Z0-9]{16}")
BASE = {"organization_id": ORG, "source_kind": "cloud_account", "source_id": ACCOUNT}


def synthetic() -> dict:
    """The synthetic account as a schema_version 1 inventory (frozen copy, tests/fixtures)."""
    return inventory_v1()


def sheet() -> dict:
    return answer_sheet_v1()


def findings(inv):
    return evaluate(inv, now=mapping.scanned_at(inv))


# ---------------------------------------------------------------- rows


def test_bucket_rows_carry_the_scanner_facts():
    inv = synthetic()
    rows = mapping.bucket_rows(inv, BASE)
    assert [r["display_path"] for r in rows] == sorted(b["name"] for b in inv["buckets"])
    for r in rows:
        assert r["asset_type"] == "s3_bucket"
        assert r["external_key"].startswith("arn:aws:s3:::")
        assert r["organization_id"] == ORG and r["source_id"] == ACCOUNT
        assert r["source_kind"] == "cloud_account"
        attrs = r["attributes"]
        for key in (
            "region",
            "public_access_block",
            "policy_is_public",
            "acl_public",
            "encryption",
            "versioning",
            "logging_enabled",
            "tags",
        ):
            assert key in attrs
        assert attrs["arn"] == r["external_key"]
    records = next(r for r in rows if r["display_path"] == "ds-synth-private-records")
    assert records["attributes"]["region"] == "ap-south-1"
    assert records["attributes"]["versioning"] == "Enabled"


def test_identity_rows_users_and_roles():
    inv = synthetic()
    rows = mapping.identity_rows(inv, BASE)
    assert len(rows) == len(inv["users"]) + len(inv["roles"]) == 9
    by_name = {r["name"]: r for r in rows}
    admin = by_name["ds-synth-admin"]
    assert admin["accessor_type"] == "aws_iam_user"
    assert admin["product"] == "aws" and admin["can_send_out"] is None
    attrs = admin["attributes"]
    assert attrs["mfa_active"] is False and attrs["password_enabled"] is True
    assert attrs["is_admin"] is True
    assert attrs["attached_policy_names"] == ["AdministratorAccess"]
    (key,) = attrs["access_keys"]
    assert set(key) == {"key_id_last4", "status", "created_at", "last_used_at"}
    assert len(key["key_id_last4"]) == 4

    analyst = by_name["ds-synth-analyst"]["attributes"]
    assert analyst["is_admin"] is False
    # last_used_at of a user: the latest of its password and key use.
    assert analyst["last_used_at"] == analyst["access_keys"][0]["last_used_at"]

    role = by_name["ds-synth-open-trust"]
    assert role["accessor_type"] == "aws_iam_role"
    assert role["attributes"]["trust"]["principals"] == [{"type": "AWS", "value": "*"}]
    assert role["attributes"]["access_keys"] == []
    assert by_name["AWSServiceRoleForElasticBeanstalk"]["attributes"]["service_linked"] is True


def test_nothing_secret_is_kept():
    inv = synthetic()
    # Plant a full-looking key id and an external ID condition: neither may survive.
    inv["users"][0]["access_keys"][0]["key_id_last4"] = "AKIAABCDEFGHIJKLMNOP"
    inv["roles"][0]["trust_policy"]["Statement"][0]["Condition"] = {
        "StringEquals": {"sts:ExternalId": "ds-secret-external-id-value"}
    }
    text = json.dumps(
        [mapping.bucket_rows(inv, BASE), mapping.identity_rows(inv, BASE)], default=str
    )
    assert not FULL_KEY.search(text)
    assert "ds-secret-external-id-value" not in text
    assert '"Statement"' not in text  # no policy documents
    assert mapping.identity_rows(inv, BASE)[0]["attributes"]["trust"]["external_id_required"]


def test_long_arns_are_hashed_into_the_key():
    short = "arn:aws:iam::123456789012:role/app"
    assert mapping.external_key(short) == short
    long = "arn:aws:iam::123456789012:role/" + "p/" * 150 + "app"
    key = mapping.external_key(long)
    assert key.startswith("sha256:") and len(key) <= 255
    assert key == mapping.external_key(long)


# ---------------------------------------------------------------- edges


def test_edges_are_the_answer_sheets_21_reach_rows():
    inv = synthetic()
    edges = mapping.edge_facts(inv)
    expected = sheet()["reach"]
    assert len(edges) == len(expected) == 21
    got = {
        (e.accessor_key, e.asset_key): (e.can_read, e.can_write, e.evidence["conditional"])
        for e in edges
    }
    want = {
        (r["principal_arn"], r["bucket_arn"]): (r["can_read"], r["can_write"], r["conditional"])
        for r in expected
    }
    assert got == want
    for e in edges:
        assert e.evidence["policy_keys"]


def test_edges_skip_unknown_identities_and_buckets():
    inv = synthetic()
    inv["reach"].append(
        {
            "principal_arn": "arn:aws:iam::123456789012:role/gone",
            "bucket_arn": "arn:aws:s3:::ds-synth-open-config",
            "can_read": True,
            "can_write": False,
            "conditional": False,
            "policy_keys": [],
        }
    )
    assert len(mapping.edge_facts(inv)) == 21


# ---------------------------------------------------------------- findings


def test_findings_match_the_answer_sheet():
    inv = synthetic()
    facts = mapping.finding_facts(findings(inv), ORG, ACCOUNT)
    answer = sheet()
    triples = {(f.rule_id, f.details["subject_arn"], f.severity) for f in facts}
    listed = {(f["rule_id"], f["subject_arn"], f["severity"]) for f in answer["findings"]}
    assert triples == listed and len(listed) == answer["findings_total"] == 17
    # AWS-ROOT-001 fires once per root problem (active key, no MFA): 18 rows for 17 entries.
    assert len(facts) == 18
    root = [f for f in facts if f.rule_id == "AWS-ROOT-001"]
    assert sorted(f.details["problem"] for f in root) == ["access_keys", "no_mfa"]
    for f in facts:
        assert f.details["title"] and f.details["fix"]
        assert f.details["cloud_account_id"] == str(ACCOUNT)
        assert f.subject_kind in ("bucket", "user", "role", "account")
    assert not FULL_KEY.search(json.dumps([f.details for f in facts]))


def test_dedup_keys_are_stable_and_per_organization():
    inv = synthetic()
    a = [f.dedup_key for f in mapping.finding_facts(findings(inv), ORG, ACCOUNT)]
    b = [f.dedup_key for f in mapping.finding_facts(findings(synthetic()), ORG, ACCOUNT)]
    c = [f.dedup_key for f in mapping.finding_facts(findings(inv), OTHER_ORG, ACCOUNT)]
    assert a == b
    assert len(set(a)) == len(a)
    assert not set(a) & set(c)
    assert all(len(k) == 64 for k in a)


def _open(inv, org=ORG):
    return [
        mapping.OpenFinding(uuid.uuid4(), f.dedup_key, f.rule_id, f.details["subject_arn"], None)
        for f in mapping.finding_facts(findings(inv), org, ACCOUNT)
    ]


def test_complete_scan_resolves_whatever_was_not_produced():
    inv = synthetic()
    open_rows = _open(inv)
    fixed = inv["buckets"][1]  # ds-synth-open-config
    fixed["versioning"] = "Enabled"
    produced = {f.dedup_key for f in mapping.finding_facts(findings(inv), ORG, ACCOUNT)}
    resolve = mapping.findings_to_resolve(
        open_rows, produced, partial=False, seen=mapping.seen_subjects(inv), unknowns=[]
    )
    (gone,) = [r for r in open_rows if r.id in resolve]
    assert (gone.rule_id, gone.subject_arn) == ("AWS-S3-003", fixed["arn"])

    # A bucket that disappeared: all of its findings go.
    inv2 = synthetic()
    removed = inv2["buckets"].pop(4)  # ds-synth-public-site
    produced2 = {f.dedup_key for f in mapping.finding_facts(findings(inv2), ORG, ACCOUNT)}
    resolve2 = mapping.findings_to_resolve(
        _open(synthetic()),
        produced2,
        partial=False,
        seen=mapping.seen_subjects(inv2),
        unknowns=[],
    )
    assert len(resolve2) == 3  # S3-001, S3-003, S3-004 of the removed bucket
    assert removed["arn"] not in mapping.seen_subjects(inv2)


def test_partial_scan_keeps_unread_subjects_and_unknown_checks():
    full = synthetic()
    open_rows = _open(full)

    inv = synthetic()
    inv["partial"] = True
    inv["buckets"].pop(4)  # public-site not listed this time
    inv["buckets"][0]["logging_enabled"] = None  # access-logs: logging not read
    inv["buckets"][1]["versioning"] = "Enabled"  # open-config: really fixed
    evaluation = evaluate_all(inv, now=mapping.scanned_at(inv))
    produced = {f.dedup_key for f in mapping.finding_facts(evaluation.findings, ORG, ACCOUNT)}
    resolve = mapping.findings_to_resolve(
        open_rows,
        produced,
        partial=True,
        seen=mapping.seen_subjects(inv),
        unknowns=evaluation.unknowns,
    )
    resolved = {(r.rule_id, r.subject_arn) for r in open_rows if r.id in resolve}
    assert resolved == {("AWS-S3-003", "arn:aws:s3:::ds-synth-open-config")}

    # The same input as a complete scan would resolve the unread ones too.
    resolve_all = mapping.findings_to_resolve(
        open_rows,
        produced,
        partial=False,
        seen=mapping.seen_subjects(inv),
        unknowns=evaluation.unknowns,
    )
    assert len(resolve_all) == 1 + 3 + 1


def test_unknown_key_check_protects_only_that_key():
    arn = "arn:aws:iam::123456789012:user/u"
    k1 = mapping.OpenFinding(uuid.uuid4(), "k1", "AWS-IAM-004", arn, "AAAA")
    k2 = mapping.OpenFinding(uuid.uuid4(), "k2", "AWS-IAM-004", arn, "BBBB")
    unknowns = [Unknown("AWS-IAM-004", arn, "user", "AAAA", "not read")]
    resolve = mapping.findings_to_resolve(
        [k1, k2], set(), partial=True, seen={arn}, unknowns=unknowns
    )
    assert resolve == [k2.id]


def test_summary_shape():
    inv = synthetic()
    s = mapping.summary(inv, findings(inv))
    assert s == {
        "buckets": 5,
        "users": 2,
        "roles": 7,
        "findings": {"high": 6, "medium": 4, "low": 8},
    }
    assert mapping.job_status(inv) == "succeeded"
    assert mapping.job_status({**inv, "partial": True}) == "partial"


# ---------------------------------------------------------------- errors


def test_errors_are_sanitised():
    errs = mapping.sanitise_errors(
        [
            {
                "service": "s3",
                "operation": "GetBucketTagging",
                "code": "AccessDenied",
                "resource": "bucket/acme",
                "message": "User arn:aws:iam::999999999999:user/x is not authorized",
                "request_id": "ABC123",
            },
            "junk",
            {"code": "Throttling <script>"},
        ]
    )
    assert errs == [
        {
            "service": "s3",
            "operation": "GetBucketTagging",
            "code": "AccessDenied",
            "resource": "bucket/acme",
        },
        {"code": "Throttlingscript"},
    ]
    assert len(mapping.sanitise_errors([{"code": "X"}] * 500)) == mapping.MAX_ERRORS
    assert mapping.error_text("AssumeRole", "AccessDenied") == "AssumeRole: AccessDenied"
    assert mapping.error_text(None, None) == "error"


def test_scan_errors_never_carry_messages():
    assert scan_error(AwsAccessError("AssumeRole", "AccessDenied")) == "AssumeRole: AccessDenied"
    assert scan_error(AccountMismatchError("111122223333", "999999999999")) == "account_mismatch"
    assert scan_error(ValueError("arn:aws:iam::999999999999:role/x")) == "invalid_role_arn"
    assert scan_error(RuntimeError("request id 123 arn:aws:...")) == "internal_error"


# ---------------------------------------------------------------- inputs


def test_external_ids_are_fresh_and_well_formed():
    ids = {mapping.new_external_id() for _ in range(50)}
    assert len(ids) == 50
    assert all(mapping.EXTERNAL_ID.match(i) for i in ids)


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:iam::123456789012:role/DataShieldReadOnly",
        "arn:aws:iam::123456789012:role/team/security/DataShieldReadOnly",
        "  arn:aws:iam::123456789012:role/Data.Shield+Read=Only@x-1  ",
    ],
)
def test_role_arn_accepted(arn):
    assert mapping.validate_role_arn(arn, AWS_ACCOUNT) == arn.strip()


@pytest.mark.parametrize(
    "arn",
    [
        "",
        "arn:aws:iam::210987654321:role/DataShieldReadOnly",  # another account
        "arn:aws:iam::123456789012:user/DataShieldReadOnly",  # not a role
        "arn:aws-cn:iam::123456789012:role/DataShieldReadOnly",  # v1: aws partition only
        "arn:aws:iam::123456789012:role/",
        "arn:aws:iam::123456789012:role/bad name",
        "arn:aws:iam::123456789012:role/x'\n",
        "arn:aws:iam::123456789012:role/" + "a" * 65,
        "arn:aws:iam::123456789012:role//double",
    ],
)
def test_role_arn_refused(arn):
    with pytest.raises(ValueError):
        mapping.validate_role_arn(arn, AWS_ACCOUNT)


def test_create_and_update_bodies():
    body = CloudAccountCreate(account_id=" 1234-5678-9012 ", name="  Prod  ")
    assert (body.provider, body.account_id, body.name) == ("aws", "123456789012", "Prod")
    for bad in ({"account_id": "12345", "name": "x"}, {"account_id": "123456789012", "name": " "}):
        with pytest.raises(ValidationError):
            CloudAccountCreate(**bad)
    with pytest.raises(ValidationError):
        CloudAccountCreate(provider="gcp", account_id="123456789012", name="x")
    with pytest.raises(ValidationError):
        CloudAccountCreate(account_id="123456789012", name="x", external_id="mine")

    patch = CloudAccountUpdate(regions=["us-east-1", "ap-south-1", "us-east-1"])
    assert patch.regions == ["ap-south-1", "us-east-1"]
    assert patch.model_dump(exclude_unset=True) == {"regions": ["ap-south-1", "us-east-1"]}
    with pytest.raises(ValidationError):
        CloudAccountUpdate(regions=["mars-1"])
    with pytest.raises(ValidationError):
        CloudAccountUpdate(status="verified")


# ---------------------------------------------------------------- verify


ROLE = f"arn:aws:iam::{AWS_ACCOUNT}:role/DataShieldReadOnly"
EXT = "ds-0123456789abcdef0123456789abcdef"


def test_verify_with_a_moto_session_is_verified():
    build = load_build_account()
    with build.synthetic_account() as sess:
        calls = []

        def factory(role_arn, external_id):
            calls.append((role_arn, external_id))
            return sess

        outcome = verify_account(factory, ROLE, EXT, AWS_ACCOUNT, timeout=60)
    assert calls == [(ROLE, EXT)]
    assert outcome.status == "verified" and outcome.error is None
    assert outcome.coverage and all("permission" in c for c in outcome.coverage)


def test_verify_account_mismatch_hides_the_other_account():
    build = load_build_account()
    with build.synthetic_account() as sess:
        outcome = verify_account(lambda *_: sess, ROLE, EXT, "111122223333", timeout=60)
    assert outcome.status == "failed" and outcome.error == "account_mismatch"
    assert outcome.coverage is None
    assert AWS_ACCOUNT not in json.dumps(outcome.__dict__)


def test_verify_access_denied_and_other_failures():
    def denied(*_):
        raise AwsAccessError("AssumeRole", "AccessDenied")

    def bad_arn(*_):
        raise ValueError("role_arn is not an IAM role ARN")

    def boom(*_):
        raise RuntimeError("secret-looking message arn:aws:iam::999999999999:role/x")

    def slow(*_):
        time.sleep(2)
        raise AssertionError("should have timed out")

    assert verify_account(denied, ROLE, EXT, AWS_ACCOUNT, timeout=5).error == (
        "AssumeRole: AccessDenied"
    )
    assert verify_account(bad_arn, ROLE, EXT, AWS_ACCOUNT, timeout=5).error == "invalid_role_arn"
    assert verify_account(boom, ROLE, EXT, AWS_ACCOUNT, timeout=5).error == "internal_error"
    started = time.monotonic()
    out = verify_account(slow, ROLE, EXT, AWS_ACCOUNT, timeout=0.2)
    assert out.status == "failed" and out.error == "timeout"
    assert time.monotonic() - started < 1.5


def test_verify_caller_identity_failure():
    with mock_aws():
        import boto3

        sess = boto3.Session(region_name="us-east-1")
        original = sess.client

        def client(name, *a, **kw):
            c = original(name, *a, **kw)
            if name == "sts":

                def refuse(**_):
                    from botocore.exceptions import ClientError

                    raise ClientError(
                        {"Error": {"Code": "ExpiredToken", "Message": "x"}}, "GetCallerIdentity"
                    )

                c.get_caller_identity = refuse
            return c

        sess.client = client
        out = verify_account(lambda *_: sess, ROLE, EXT, AWS_ACCOUNT, timeout=30)
    assert out.status == "failed" and out.error == "GetCallerIdentity: ExpiredToken"


def test_copy_of_inventory_is_not_mutated():
    inv = synthetic()
    before = copy.deepcopy(inv)
    mapping.bucket_rows(inv, BASE)
    mapping.identity_rows(inv, BASE)
    mapping.edge_facts(inv)
    mapping.finding_facts(findings(inv), ORG, ACCOUNT)
    assert inv == before


def test_sanitized_inventory_cuts_key_ids_for_rules_too():
    inv = synthetic()
    inv["users"][0]["access_keys"][0]["key_id_last4"] = "AKIAABCDEFGHIJKLMNOP"
    clean = mapping.sanitized_inventory(inv)
    assert clean["users"][0]["access_keys"][0]["key_id_last4"] == "MNOP"
    assert inv["users"][0]["access_keys"][0]["key_id_last4"] == "AKIAABCDEFGHIJKLMNOP"


def test_sanitized_inventory_truncates_stray_key_ids_anywhere():
    # A scanner bug that leaves a whole key id in a role field, an error resource or a nested
    # evidence string must not carry the full id into anything derived from the inventory.
    inv = synthetic()
    inv["roles"][0]["note"] = "created with AKIAABCDEFGHIJKLMNOP by the pipeline"
    inv["errors"] = [
        {"service": "iam", "operation": "ListAccessKeys", "key": "ASIAZZZZZZZZZZZZ2345"}
    ]
    inv["reach"] = [{"evidence": {"keys": ["AKIA0000000000001234"]}}]
    before = copy.deepcopy(inv)

    clean = mapping.sanitized_inventory(inv)

    assert clean["roles"][0]["note"] == "created with MNOP by the pipeline"
    assert clean["errors"][0]["key"] == "2345"
    assert clean["reach"][0]["evidence"]["keys"] == ["1234"]
    # No full key id survives anywhere in the cleaned inventory...
    assert not FULL_KEY.search(json.dumps(clean, default=str))
    # ...and the input is never mutated.
    assert inv == before
