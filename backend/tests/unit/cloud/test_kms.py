"""KMS collector against moto: customer and AWS managed keys, rotation, key policies,
aliases, refused and unsupported calls, and key ARN resolution for buckets."""

import json

import pytest
from moto import mock_aws

from app.cloud.aws.common import Recorder
from app.cloud.aws.kms import collect_kms, resolve_key_arn
from tests.unit.cloud.synthetic import load_build_account

ACCOUNT = "123456789012"
OPEN_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
            "Action": "kms:*",
            "Resource": "*",
        },
        {"Effect": "Allow", "Principal": "*", "Action": "kms:Decrypt", "Resource": "*"},
    ],
}


@pytest.fixture
def session():
    with mock_aws():
        yield load_build_account().session()


def make_key(sess, region="ap-south-1", alias=None, policy=None, rotation=False):
    kms = sess.client("kms", region_name=region)
    kwargs = {"Policy": json.dumps(policy)} if policy else {}
    meta = kms.create_key(**kwargs)["KeyMetadata"]
    if alias:
        kms.create_alias(AliasName=alias, TargetKeyId=meta["KeyId"])
    if rotation:
        kms.enable_key_rotation(KeyId=meta["KeyId"])
    return meta


def test_customer_keys_with_rotation_policy_and_aliases(session):
    a = make_key(session, alias="alias/ds-test-a", policy=OPEN_POLICY)
    b = make_key(session, region="us-east-1", alias="alias/ds-test-b", rotation=True)
    session.client("kms", region_name="us-east-1").create_alias(
        AliasName="alias/ds-test-b2", TargetKeyId=b["KeyId"]
    )
    rec = Recorder()
    result = collect_kms(session, ["ap-south-1", "us-east-1"], rec)
    assert result.keys == [
        {
            "arn": a["Arn"],
            "id": a["KeyId"],
            "region": "ap-south-1",
            "manager": "CUSTOMER",
            "state": "Enabled",
            "rotation_enabled": False,
            "aliases": ["alias/ds-test-a"],
            "policy": OPEN_POLICY,
            "errors": [],
        },
        {
            "arn": b["Arn"],
            "id": b["KeyId"],
            "region": "us-east-1",
            "manager": "CUSTOMER",
            "state": "Enabled",
            "rotation_enabled": True,
            "aliases": ["alias/ds-test-b", "alias/ds-test-b2"],
            "policy": result.keys[1]["policy"],  # moto's default policy
            "errors": [],
        },
    ]
    assert result.keys[1]["policy"]["Statement"][0]["Principal"] == {
        "AWS": f"arn:aws:iam::{ACCOUNT}:root"
    }
    assert result.aliases[("ap-south-1", "alias/ds-test-a")] == a["KeyId"]
    # moto also lists the aliases of AWS managed keys (alias/aws/s3, ...)
    assert ("ap-south-1", "alias/aws/s3") in result.aliases
    assert rec.partial is False


def test_aws_managed_keys_get_no_rotation_or_policy_read(session):
    meta = make_key(session)
    build = load_build_account()

    def as_aws_managed(parsed, _params):  # moto cannot create an AWS managed key
        parsed["KeyMetadata"]["KeyManager"] = "AWS"

    build.patch_response(session, "kms", "DescribeKey", as_aws_managed)
    calls = []
    session.events.register("before-call.kms", lambda model, **_: calls.append(model.name))
    (key,) = collect_kms(session, ["ap-south-1"], Recorder()).keys
    assert key["manager"] == "AWS" and key["arn"] == meta["Arn"]
    assert key["rotation_enabled"] is None and key["policy"] is None
    assert "GetKeyRotationStatus" not in calls and "GetKeyPolicy" not in calls


def test_keys_without_rotation_support_are_unknown_not_errors(session):
    make_key(session)
    load_build_account().deny_operation(
        session, "kms", "GetKeyRotationStatus", code="UnsupportedOperationException"
    )
    rec = Recorder()
    (key,) = collect_kms(session, ["ap-south-1"], rec).keys
    assert key["rotation_enabled"] is None and key["errors"] == []
    assert key["policy"] is not None
    assert rec.partial is False


def test_refused_key_policy_is_recorded_on_the_key(session):
    meta = make_key(session)
    load_build_account().deny_operation(
        session, "kms", "GetKeyPolicy", code="AccessDeniedException"
    )
    rec = Recorder()
    (key,) = collect_kms(session, ["ap-south-1"], rec).keys
    assert key["policy"] is None and key["rotation_enabled"] is False
    assert key["errors"] == [{"operation": "GetKeyPolicy", "code": "AccessDeniedException"}]
    assert rec.partial is True
    assert rec.errors[0]["resource"] == meta["Arn"]
    assert {c["permission"]: c["status"] for c in rec.coverage()}["kms:GetKeyPolicy"] == "denied"


def test_refused_describe_leaves_the_key_unknown(session):
    make_key(session)
    load_build_account().deny_operation(session, "kms", "DescribeKey")
    rec = Recorder()
    (key,) = collect_kms(session, ["ap-south-1"], rec).keys
    assert key["manager"] is None and key["state"] is None and key["policy"] is None
    assert key["errors"] == [{"operation": "DescribeKey", "code": "AccessDenied"}]
    assert rec.partial is True


def test_refused_key_list(session):
    make_key(session)
    make_key(session, region="us-east-1")
    build = load_build_account()
    build.deny_operation(session, "kms", "ListKeys", region="ap-south-1")
    rec = Recorder()
    keys = collect_kms(session, ["ap-south-1", "us-east-1"], rec).keys
    assert [k["region"] for k in keys] == ["us-east-1"]
    assert rec.errors[0]["resource"] == "region/ap-south-1"
    build.deny_operation(session, "kms", "ListKeys")
    assert collect_kms(session, ["ap-south-1", "us-east-1"], Recorder()).keys is None
    assert collect_kms(session, None, Recorder()).keys is None


def test_resolve_key_arn():
    aliases = {("ap-south-1", "alias/app"): "k-1", ("ap-south-1", "alias/aws/s3"): "k-s3"}
    arn = f"arn:aws:kms:ap-south-1:{ACCOUNT}:key/"
    assert resolve_key_arn(arn + "k-9", "ap-south-1", ACCOUNT, aliases) == arn + "k-9"
    assert resolve_key_arn("k-9", "ap-south-1", ACCOUNT, aliases) == arn + "k-9"
    assert resolve_key_arn("alias/app", "ap-south-1", ACCOUNT, aliases) == arn + "k-1"
    alias_arn = f"arn:aws:kms:ap-south-1:{ACCOUNT}:alias/app"
    assert resolve_key_arn(alias_arn, "us-east-1", ACCOUNT, aliases) == arn + "k-1"
    assert resolve_key_arn(None, "ap-south-1", ACCOUNT, aliases) == arn + "k-s3"  # aws/s3
    # unknown: never a guess
    assert resolve_key_arn("alias/gone", "ap-south-1", ACCOUNT, aliases) is None
    assert resolve_key_arn(None, "us-east-1", ACCOUNT, aliases) is None
    assert resolve_key_arn("k-1", None, ACCOUNT, aliases) is None
    other = "arn:aws:kms:ap-south-1:210987654321:alias/app"
    assert resolve_key_arn(other, "ap-south-1", ACCOUNT, aliases) is None
