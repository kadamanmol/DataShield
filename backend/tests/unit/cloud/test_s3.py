"""S3 collector against moto: observations, absent answers, AccessDenied on one bucket."""

import json

import pytest
from moto import mock_aws

from app.cloud.aws.common import Recorder
from app.cloud.aws.s3 import (
    NOT_CONFIGURED_PAB,
    account_public_access_block,
    collect_buckets,
    policy_looks_public,
    region_from_location,
)
from tests.unit.cloud.synthetic import load_build_account

ACCOUNT = "123456789012"
ALL_TRUE = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


@pytest.fixture
def session():
    with mock_aws():
        yield load_build_account().session()


def by_name(buckets):
    return {b["name"]: b for b in buckets}


def test_bare_bucket_gives_absent_answers_not_errors(session):
    session.client("s3").create_bucket(Bucket="ds-test-bare")
    rec = Recorder()
    (bucket,) = collect_buckets(session, rec)
    assert bucket == {
        "name": "ds-test-bare",
        "arn": "arn:aws:s3:::ds-test-bare",
        "region": "us-east-1",
        "created_at": bucket["created_at"],
        "public_access_block": NOT_CONFIGURED_PAB,  # NoSuchPublicAccessBlockConfiguration
        "policy_is_public": False,  # NoSuchBucketPolicy
        "acl_public": False,
        "encryption": {"algorithm": None, "kms_key_id": None},  # ...ConfigurationNotFoundError
        "versioning": "Disabled",
        "logging_enabled": False,
        "tags": {},  # NoSuchTagSet
        "errors": [],
    }
    assert bucket["created_at"].endswith("Z")
    assert rec.partial is False
    assert rec.errors == []


def test_configured_buckets(session):
    s3 = session.client("s3", region_name="ap-south-1")
    where = {"LocationConstraint": "ap-south-1"}
    s3.create_bucket(
        Bucket="ds-test-logs", ACL="log-delivery-write", CreateBucketConfiguration=where
    )
    s3.create_bucket(Bucket="ds-test-data", CreateBucketConfiguration=where)
    s3.put_public_access_block(Bucket="ds-test-data", PublicAccessBlockConfiguration=ALL_TRUE)
    s3.put_bucket_versioning(Bucket="ds-test-data", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_logging(
        Bucket="ds-test-data",
        BucketLoggingStatus={
            "LoggingEnabled": {"TargetBucket": "ds-test-logs", "TargetPrefix": "x/"}
        },
    )
    s3.put_bucket_encryption(
        Bucket="ds-test-data",
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": "arn:aws:kms:ap-south-1:123456789012:key/k",
                    }
                }
            ]
        },
    )
    s3.put_bucket_tagging(
        Bucket="ds-test-data", Tagging={"TagSet": [{"Key": "env", "Value": "prod"}]}
    )
    s3.put_bucket_versioning(Bucket="ds-test-logs", VersioningConfiguration={"Status": "Suspended"})
    rec = Recorder()
    buckets = by_name(collect_buckets(session, rec))
    data = buckets["ds-test-data"]
    assert data["region"] == "ap-south-1"
    assert data["public_access_block"] == {
        "block_public_acls": True,
        "ignore_public_acls": True,
        "block_public_policy": True,
        "restrict_public_buckets": True,
    }
    assert data["versioning"] == "Enabled"
    assert data["logging_enabled"] is True
    assert data["encryption"] == {
        "algorithm": "aws:kms",
        "kms_key_id": "arn:aws:kms:ap-south-1:123456789012:key/k",
    }
    assert data["tags"] == {"env": "prod"}
    logs = buckets["ds-test-logs"]
    assert logs["versioning"] == "Suspended"
    assert logs["acl_public"] is False  # the log-delivery group is not the public
    assert rec.partial is False


def test_public_policy_and_public_acl(session):
    s3 = session.client("s3")
    s3.create_bucket(Bucket="ds-test-policy")
    s3.put_bucket_policy(
        Bucket="ds-test-policy",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::ds-test-policy/*",
                    }
                ],
            }
        ),
    )
    s3.create_bucket(Bucket="ds-test-acl", ACL="public-read")
    buckets = by_name(collect_buckets(session, Recorder()))
    assert buckets["ds-test-policy"]["policy_is_public"] is True
    assert buckets["ds-test-policy"]["acl_public"] is False
    assert buckets["ds-test-acl"]["policy_is_public"] is False
    assert buckets["ds-test-acl"]["acl_public"] is True


def test_access_denied_on_one_bucket_is_recorded_and_the_scan_goes_on(session):
    s3 = session.client("s3")
    for name in ("ds-test-a", "ds-test-b", "ds-test-c"):
        s3.create_bucket(Bucket=name)
    load_build_account().deny_operation(session, "s3", "GetBucketTagging", "ds-test-b")
    rec = Recorder()
    buckets = by_name(collect_buckets(session, rec))
    assert set(buckets) == {"ds-test-a", "ds-test-b", "ds-test-c"}
    assert buckets["ds-test-b"]["tags"] is None  # unknown, not {}
    assert buckets["ds-test-b"]["errors"] == [
        {"operation": "GetBucketTagging", "code": "AccessDenied"}
    ]
    assert buckets["ds-test-b"]["versioning"] == "Disabled"  # the rest still read
    assert buckets["ds-test-a"]["tags"] == {} and buckets["ds-test-a"]["errors"] == []
    assert rec.partial is True
    assert rec.errors == [
        {
            "service": "s3",
            "operation": "GetBucketTagging",
            "code": "AccessDenied",
            "resource": "arn:aws:s3:::ds-test-b",
        }
    ]
    cov = {c["permission"]: c["status"] for c in rec.coverage()}
    assert cov["s3:GetBucketTagging"] == "partial"
    assert cov["s3:GetBucketVersioning"] == "ok"


def test_policy_status_refused_falls_back_to_the_policy(session):
    s3 = session.client("s3")
    s3.create_bucket(Bucket="ds-test-fallback")
    s3.put_bucket_policy(
        Bucket="ds-test-fallback",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "*"},
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::ds-test-fallback/*",
                    }
                ],
            }
        ),
    )
    load_build_account().deny_operation(session, "s3", "GetBucketPolicyStatus")
    rec = Recorder()
    (bucket,) = collect_buckets(session, rec)
    assert bucket["policy_is_public"] is True
    assert bucket["errors"] == [{"operation": "GetBucketPolicyStatus", "code": "AccessDenied"}]
    assert rec.partial is True


def test_every_bucket_read_refused_leaves_values_unknown(session):
    session.client("s3").create_bucket(Bucket="ds-test-locked")
    build = load_build_account()
    for op in (
        "GetPublicAccessBlock",
        "GetBucketPolicyStatus",
        "GetBucketPolicy",
        "GetBucketAcl",
        "GetBucketEncryption",
        "GetBucketVersioning",
        "GetBucketLogging",
        "GetBucketTagging",
    ):
        build.deny_operation(session, "s3", op)
    (bucket,) = collect_buckets(session, Recorder())
    for key in (
        "public_access_block",
        "policy_is_public",
        "acl_public",
        "encryption",
        "versioning",
        "logging_enabled",
        "tags",
    ):
        assert bucket[key] is None, key
    assert len(bucket["errors"]) == 8


def test_bucket_list_refused(session):
    session.client("s3").create_bucket(Bucket="ds-test-hidden")
    load_build_account().deny_operation(session, "s3", "ListBuckets")
    rec = Recorder()
    assert collect_buckets(session, rec) is None
    assert rec.partial is True


def test_account_public_access_block(session):
    rec = Recorder()
    assert account_public_access_block(session, ACCOUNT, rec) == NOT_CONFIGURED_PAB
    session.client("s3control").put_public_access_block(
        AccountId=ACCOUNT, PublicAccessBlockConfiguration=ALL_TRUE
    )
    assert all(account_public_access_block(session, ACCOUNT, rec).values())
    assert rec.partial is False
    load_build_account().deny_operation(session, "s3control", "GetPublicAccessBlock")
    assert account_public_access_block(session, ACCOUNT, rec) is None
    assert rec.errors[0]["service"] == "s3control"


def test_region_and_policy_helpers():
    assert region_from_location(None) == "us-east-1"
    assert region_from_location("") == "us-east-1"
    assert region_from_location("EU") == "eu-west-1"
    assert region_from_location("ap-south-1") == "ap-south-1"
    allow_all = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}
    assert policy_looks_public({"Statement": [allow_all]}) is True
    assert policy_looks_public({"Statement": allow_all}) is True
    assert policy_looks_public({"Statement": [{**allow_all, "Condition": {"x": {}}}]}) is False
    assert policy_looks_public({"Statement": [{**allow_all, "Effect": "Deny"}]}) is False
    assert policy_looks_public({"Statement": [{**allow_all, "Principal": {"AWS": ["a", "*"]}}]})
    assert policy_looks_public(None) is None


def test_buckets_are_read_in_their_own_region(session):
    s3 = session.client("s3", region_name="eu-west-1")
    s3.create_bucket(
        Bucket="ds-test-eu", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"}
    )
    regions = []

    def seen(model, request_signer, **_):
        regions.append((model.name, request_signer.region_name))

    session.events.register("before-call.s3", seen)
    (bucket,) = collect_buckets(session, Recorder())
    assert bucket["region"] == "eu-west-1"
    assert ("ListBuckets", "us-east-1") in regions
    assert ("GetBucketVersioning", "eu-west-1") in regions
    assert ("GetBucketTagging", "eu-west-1") in regions
