#!/usr/bin/env python3
"""Build a synthetic AWS account inside moto, for testing the DataShield AWS scanner, its
rules and everything downstream. Everything here is fabricated; nothing touches real AWS.

    with synthetic_account() as session:      # moto mock + the account, built
        inventory = scan(session, ACCOUNT_ID)  # app.cloud.aws.scan
        fill_unsimulated(inventory)            # what moto cannot simulate (see README)

or simply `synthetic_inventory()`, which does all three. `answer_sheet.json` next to this
file lists the rule hits and reach rows the inventory must produce.

Run as a script to print the filled inventory as JSON:
    python3 synthetic-environment/aws/build_account.py > /tmp/inventory.json
(needs boto3 and moto, e.g. the backend's dev install).
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parents[1] / "backend"

ACCOUNT_ID = "123456789012"  # moto's default account
OTHER_ACCOUNT_ID = "210987654321"  # a fictional partner account
REGION = "us-east-1"
RECORDS_REGION = "ap-south-1"
# moto loads AWS managed policies (AdministratorAccess) only when asked to.
MOCK_CONFIG: dict[str, Any] = {"iam": {"load_aws_managed_policies": True}}
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
FAKE_KMS_KEY = f"arn:aws:kms:{RECORDS_REGION}:{ACCOUNT_ID}:key/00000000-0000-4000-8000-000000000000"

PUBLIC_SITE = "ds-synth-public-site"  # bucket policy with Principal "*"
PUBLIC_ACL = "ds-synth-public-acl"  # ACL public-read
OPEN_CONFIG = "ds-synth-open-config"  # public access block off, but nothing public
PRIVATE_RECORDS = "ds-synth-private-records"  # fully blocked, versioned, logged, KMS, tagged
ACCESS_LOGS = "ds-synth-access-logs"  # log target: blocked, versioned, not itself logged

ADMIN_USER = "ds-synth-admin"
ANALYST_USER = "ds-synth-analyst"
READERS_GROUP = "ds-synth-readers"
OPEN_TRUST_ROLE = "ds-synth-open-trust"
PARTNER_ROLE = "ds-synth-partner"
PARTNER_SAFE_ROLE = "ds-synth-partner-safe"
PIPELINE_ROLE = "ds-synth-data-pipeline"
AUDITOR_ROLE = "ds-synth-auditor"
VPN_READER_ROLE = "ds-synth-vpn-reader"
SERVICE_LINKED_SERVICE = "elasticbeanstalk.amazonaws.com"
SERVICE_LINKED_ROLE = "AWSServiceRoleForElasticBeanstalk"

FAKE_PASSWORD = "Synthetic-Only-Pa55word!"  # noqa: S105  moto login profile, not a real one


def _doc(*statements: dict[str, Any]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def _trust(principal: dict[str, Any], condition: dict[str, Any] | None = None) -> str:
    st: dict[str, Any] = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        st["Condition"] = condition
    return _doc(st)


SERVICE_TRUST = _trust({"Service": "ec2.amazonaws.com"})


def session() -> boto3.Session:
    """A session with fake credentials (moto accepts any)."""
    return boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",  # noqa: S106
        region_name=REGION,
    )


def build_account(sess: boto3.Session | None = None) -> dict[str, str]:
    """Create the account's buckets and identities. Call inside an active
    `mock_aws(config=MOCK_CONFIG)`. Returns a name -> ARN map of what it made."""
    sess = sess or session()
    s3 = sess.client("s3", region_name=REGION)
    s3_mumbai = sess.client("s3", region_name=RECORDS_REGION)
    iam = sess.client("iam")

    # --- S3 -------------------------------------------------------------------------
    # No account-level public access block: nothing is blocked account-wide.
    s3.create_bucket(Bucket=PUBLIC_SITE)
    s3.put_bucket_policy(
        Bucket=PUBLIC_SITE,
        Policy=_doc(
            {
                "Sid": "PublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{PUBLIC_SITE}/*",
            }
        ),
    )
    s3.put_bucket_tagging(Bucket=PUBLIC_SITE, Tagging={"TagSet": [{"Key": "env", "Value": "prod"}]})

    s3.create_bucket(Bucket=PUBLIC_ACL, ACL="public-read")

    s3.create_bucket(Bucket=OPEN_CONFIG)
    s3.put_public_access_block(
        Bucket=OPEN_CONFIG,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )
    s3.put_bucket_encryption(
        Bucket=OPEN_CONFIG,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )

    full_block = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    where = {"LocationConstraint": RECORDS_REGION}
    s3_mumbai.create_bucket(
        Bucket=ACCESS_LOGS, ACL="log-delivery-write", CreateBucketConfiguration=where
    )
    s3_mumbai.put_public_access_block(Bucket=ACCESS_LOGS, PublicAccessBlockConfiguration=full_block)
    s3_mumbai.put_bucket_versioning(
        Bucket=ACCESS_LOGS, VersioningConfiguration={"Status": "Enabled"}
    )

    s3_mumbai.create_bucket(Bucket=PRIVATE_RECORDS, CreateBucketConfiguration=where)
    s3_mumbai.put_public_access_block(
        Bucket=PRIVATE_RECORDS, PublicAccessBlockConfiguration=full_block
    )
    s3_mumbai.put_bucket_versioning(
        Bucket=PRIVATE_RECORDS, VersioningConfiguration={"Status": "Enabled"}
    )
    s3_mumbai.put_bucket_logging(
        Bucket=PRIVATE_RECORDS,
        BucketLoggingStatus={
            "LoggingEnabled": {"TargetBucket": ACCESS_LOGS, "TargetPrefix": "records/"}
        },
    )
    s3_mumbai.put_bucket_encryption(
        Bucket=PRIVATE_RECORDS,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": FAKE_KMS_KEY,
                    }
                }
            ]
        },
    )
    s3_mumbai.put_bucket_tagging(
        Bucket=PRIVATE_RECORDS,
        Tagging={"TagSet": [{"Key": "env", "Value": "prod"}, {"Key": "owner", "Value": "records"}]},
    )

    # --- IAM users and groups -----------------------------------------------------------
    iam.create_user(UserName=ADMIN_USER)
    iam.create_login_profile(UserName=ADMIN_USER, Password=FAKE_PASSWORD)  # no MFA device
    iam.attach_user_policy(UserName=ADMIN_USER, PolicyArn=ADMIN_POLICY_ARN)
    iam.create_access_key(UserName=ADMIN_USER)  # fill_unsimulated makes it old and unused

    iam.create_group(GroupName=READERS_GROUP)
    iam.put_group_policy(
        GroupName=READERS_GROUP,
        PolicyName="read-open-config",
        PolicyDocument=_doc(
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{OPEN_CONFIG}/*",
            }
        ),
    )
    iam.create_user(UserName=ANALYST_USER)  # no console password
    iam.add_user_to_group(UserName=ANALYST_USER, GroupName=READERS_GROUP)
    iam.put_user_policy(
        UserName=ANALYST_USER,
        PolicyName="own-password",
        PolicyDocument=_doc(
            {
                "Effect": "Allow",
                "Action": "iam:ChangePassword",
                "Resource": f"arn:aws:iam::{ACCOUNT_ID}:user/{ANALYST_USER}",
            }
        ),
    )
    iam.create_access_key(UserName=ANALYST_USER)  # fill_unsimulated: old but used recently

    # --- IAM roles ---------------------------------------------------------------------
    iam.create_role(RoleName=OPEN_TRUST_ROLE, AssumeRolePolicyDocument=_trust({"AWS": "*"}))
    iam.create_role(
        RoleName=PARTNER_ROLE,
        AssumeRolePolicyDocument=_trust({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT_ID}:root"}),
    )
    iam.create_role(
        RoleName=PARTNER_SAFE_ROLE,
        AssumeRolePolicyDocument=_trust(
            {"AWS": f"arn:aws:iam::{OTHER_ACCOUNT_ID}:root"},
            {"StringEquals": {"sts:ExternalId": "ds-synthetic-partner-external-id"}},
        ),
    )

    iam.create_role(RoleName=PIPELINE_ROLE, AssumeRolePolicyDocument=SERVICE_TRUST)
    iam.put_role_policy(
        RoleName=PIPELINE_ROLE,
        PolicyName="s3-all",
        PolicyDocument=_doc({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::*"}),
    )

    iam.create_role(RoleName=AUDITOR_ROLE, AssumeRolePolicyDocument=SERVICE_TRUST)
    iam.put_role_policy(
        RoleName=AUDITOR_ROLE,
        PolicyName="read-most",
        PolicyDocument=_doc(
            {"Effect": "Allow", "Action": ["s3:Get*", "s3:ListBucket"], "Resource": "*"},
            {
                "Effect": "Deny",
                "Action": "s3:*",
                "Resource": [
                    f"arn:aws:s3:::{PRIVATE_RECORDS}",
                    f"arn:aws:s3:::{PRIVATE_RECORDS}/*",
                ],
            },
        ),
    )

    iam.create_role(RoleName=VPN_READER_ROLE, AssumeRolePolicyDocument=SERVICE_TRUST)
    iam.put_role_policy(
        RoleName=VPN_READER_ROLE,
        PolicyName="records-from-office",
        PolicyDocument=_doc(
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{PRIVATE_RECORDS}/*",
                "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
            }
        ),
    )

    # Service-linked role with full access: reach, but no AWS-IAM-001 (service-linked).
    iam.create_service_linked_role(AWSServiceName=SERVICE_LINKED_SERVICE)
    iam.put_role_policy(
        RoleName=SERVICE_LINKED_ROLE,
        PolicyName="service-full-access",
        PolicyDocument=_doc({"Effect": "Allow", "Action": "*", "Resource": "*"}),
    )

    made = {
        b: f"arn:aws:s3:::{b}"
        for b in (PUBLIC_SITE, PUBLIC_ACL, OPEN_CONFIG, PRIVATE_RECORDS, ACCESS_LOGS)
    }
    made.update({u: f"arn:aws:iam::{ACCOUNT_ID}:user/{u}" for u in (ADMIN_USER, ANALYST_USER)})
    made[READERS_GROUP] = f"arn:aws:iam::{ACCOUNT_ID}:group/{READERS_GROUP}"
    for r in (
        OPEN_TRUST_ROLE,
        PARTNER_ROLE,
        PARTNER_SAFE_ROLE,
        PIPELINE_ROLE,
        AUDITOR_ROLE,
        VPN_READER_ROLE,
    ):
        made[r] = f"arn:aws:iam::{ACCOUNT_ID}:role/{r}"
    made[SERVICE_LINKED_ROLE] = (
        f"arn:aws:iam::{ACCOUNT_ID}:role/aws-service-role/{SERVICE_LINKED_SERVICE}/{SERVICE_LINKED_ROLE}"
    )
    return made


def _iso(value: datetime) -> str:
    return value.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def fill_unsimulated(inventory: dict[str, Any]) -> dict[str, Any]:
    """Set, in place, the facts moto cannot produce (see README), relative to the
    inventory's `scanned_at` so the answer sheet holds whatever day the tests run:
      - root: no MFA and an active access key (moto's credential report has no root row);
      - ds-synth-admin's key: created 400 days before the scan, never used;
      - ds-synth-analyst's key: created 200 days before the scan, used 3 days before it.
    Returns the inventory."""
    at = datetime.fromisoformat(inventory["scanned_at"].replace("Z", "+00:00"))
    inventory["account"]["root"] = {"mfa_active": False, "access_keys_active": True}
    for user in inventory.get("users") or []:
        for key in user.get("access_keys") or []:
            if user["name"] == ADMIN_USER:
                key["created_at"] = _iso(at - timedelta(days=400))
                key["last_used_at"] = None
            elif user["name"] == ANALYST_USER:
                key["created_at"] = _iso(at - timedelta(days=200))
                key["last_used_at"] = _iso(at - timedelta(days=3))
    return inventory


def deny_operation(
    sess: boto3.Session, service: str, operation: str, bucket: str | None = None
) -> None:
    """Make `operation` (botocore name, e.g. "GetBucketTagging") answer AccessDenied on
    clients made from `sess` afterwards; only for `bucket` when given. moto has no way to
    deny one call on one bucket, so tests use this to simulate it."""

    def handler(params: dict[str, Any], model: Any, **_: Any) -> None:
        if bucket is None or params.get("Bucket") == bucket:
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}}, model.name
            )

    event_service = {"s3control": "s3-control"}.get(service, service)  # botocore event name
    sess.events.register(f"before-parameter-build.{event_service}.{operation}", handler)


@contextmanager
def synthetic_account() -> Iterator[boto3.Session]:
    """moto mock with AWS managed policies + the synthetic account; yields a session."""
    with mock_aws(config=MOCK_CONFIG):
        sess = session()
        build_account(sess)
        yield sess


def synthetic_inventory() -> dict[str, Any]:
    """Scan the synthetic account with app.cloud.aws and fill what moto cannot simulate."""
    if str(BACKEND) not in sys.path:
        sys.path.insert(0, str(BACKEND))
    from app.cloud.aws import scan

    with synthetic_account() as sess:
        return fill_unsimulated(scan(sess, ACCOUNT_ID))


def answer_sheet() -> dict[str, Any]:
    return json.loads((HERE / "answer_sheet.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    json.dump(synthetic_inventory(), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
