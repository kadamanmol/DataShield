#!/usr/bin/env python3
"""Build a synthetic AWS account inside moto, for testing the DataShield AWS scanner, its
rules and everything downstream. Everything here is fabricated; nothing touches real AWS.

Two versions of the same account:
  version 1: the account of AWS scanner v1 (answer_sheet.json, schema_version 1 inventory);
  version 2: version 1 plus the wave 2 additions (RDS, KMS, CloudTrail, bucket policies,
             permissions boundaries, a role chain; answer_sheet_v2.json, schema_version 2).

    with synthetic_account(version=2) as session:        # moto mock + the account, built
        inventory = scan(session, ACCOUNT_ID, regions=SCAN_REGIONS)   # app.cloud.aws.scan
        fill_unsimulated(inventory)                      # what moto cannot simulate

or simply `synthetic_inventory(version=2)`, which does all three (version 1 is the default
everywhere, so code written for v1 keeps working). `answer_sheet(version)` lists the rule
hits and reach rows the inventory must produce.

Run as a script to print the filled inventory as JSON:
    python3 synthetic-environment/aws/build_account.py [1|2] > /tmp/inventory.json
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

# --- version 2 additions -------------------------------------------------------------
SCAN_REGIONS = ["ap-south-1", "us-east-1"]  # the regions a v2 scan of this account reads
PARTNER_SHARE = "ds-synth-partner-share"  # bucket policy: another account may read
FINANCE = "ds-synth-finance"  # bucket policy: explicit Deny on ds-synth-admin
KMS_VAULT = "ds-synth-kms-vault"  # SSE-KMS; the key policy names only ds-synth-admin
DEV_USER = "ds-synth-dev"  # may assume ds-synth-report-reader (role chain)
REPORT_READER_ROLE = "ds-synth-report-reader"  # reads partner-share; trusts ds-synth-dev
BOUNDED_ROLE = "ds-synth-bounded"  # s3 read/write, but its boundary removes s3
VAULT_READER_ROLE = "ds-synth-vault-reader"  # reads kms-vault, but the key says no
NO_S3_BOUNDARY = "ds-synth-no-s3-boundary"  # Allow NotAction s3:*
READ_ONLY_BOUNDARY = "ds-synth-read-only-boundary"  # Allow s3:Get*, s3:List* (auditor)
RECORDS_KEY_ALIAS = "alias/ds-synth-records"  # private-records and private-db; default policy
VAULT_KEY_ALIAS = "alias/ds-synth-vault"  # kms-vault; policy allows only ds-synth-admin
OPEN_KEY_ALIAS = "alias/ds-synth-open"  # Principal "*" without condition, rotation off
PUBLIC_DB = "ds-synth-public-db"  # public, unencrypted, no backups
PRIVATE_DB = "ds-synth-private-db"  # private, encrypted, 7 days of backups
REGIONAL_TRAIL = "ds-synth-regional-trail"  # one region only, log validation off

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


def build_account(sess: boto3.Session | None = None, version: int = 1) -> dict[str, str]:
    """Create the account's buckets and identities (and, for version 2, the wave 2
    additions). Call inside an active `mock_aws(config=MOCK_CONFIG)`. Returns a name -> ARN
    map of what it made."""
    if version not in (1, 2):
        raise ValueError(f"unknown synthetic account version {version!r}")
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
    if version >= 2:
        made.update(build_v2_additions(sess))
    return made


FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def _tidy_bucket(s3: Any, name: str, encryption: dict[str, Any]) -> None:
    """A bucket with no v1 findings: fully blocked, versioned, logged, encrypted."""
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=FULL_BLOCK)
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_logging(
        Bucket=name,
        BucketLoggingStatus={
            "LoggingEnabled": {"TargetBucket": ACCESS_LOGS, "TargetPrefix": f"{name}/"}
        },
    )
    s3.put_bucket_encryption(
        Bucket=name,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": encryption}]
        },
    )


def _key(kms: Any, alias: str, policy: str | None, rotation: bool) -> str:
    kwargs: dict[str, Any] = {"Description": f"DataShield synthetic key {alias}"}
    if policy:
        kwargs["Policy"] = policy
    meta = kms.create_key(**kwargs)["KeyMetadata"]
    kms.create_alias(AliasName=alias, TargetKeyId=meta["KeyId"])
    if rotation:
        kms.enable_key_rotation(KeyId=meta["KeyId"])
    return meta["Arn"]


def build_v2_additions(sess: boto3.Session) -> dict[str, str]:
    """The wave 2 additions (docs/product/features/wave-2-contract.md, "Synthetic account
    v2"), on top of the version 1 account. Returns a name -> ARN map of what it made."""
    iam = sess.client("iam")
    s3 = sess.client("s3", region_name=RECORDS_REGION)
    kms = sess.client("kms", region_name=RECORDS_REGION)
    rds = sess.client("rds", region_name=RECORDS_REGION)
    trail = sess.client("cloudtrail", region_name=RECORDS_REGION)
    account_root = f"arn:aws:iam::{ACCOUNT_ID}:root"
    admin_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/{ADMIN_USER}"
    dev_arn = f"arn:aws:iam::{ACCOUNT_ID}:user/{DEV_USER}"
    made: dict[str, str] = {}

    # --- KMS (ap-south-1) ------------------------------------------------------------
    # records: moto's default key policy, which delegates to the account root (IAM decides)
    made[RECORDS_KEY_ALIAS] = _key(kms, RECORDS_KEY_ALIAS, None, rotation=True)
    made[VAULT_KEY_ALIAS] = _key(
        kms,
        VAULT_KEY_ALIAS,
        _doc(
            {
                "Sid": "OnlyTheAdminUser",
                "Effect": "Allow",
                "Principal": {"AWS": admin_arn},
                "Action": "kms:*",
                "Resource": "*",
            }
        ),
        rotation=True,
    )
    made[OPEN_KEY_ALIAS] = _key(
        kms,
        OPEN_KEY_ALIAS,
        _doc(
            {
                "Sid": "AccountAdmin",
                "Effect": "Allow",
                "Principal": {"AWS": account_root},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "AnyoneMayUse",
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"],
                "Resource": "*",
            },
        ),
        rotation=False,
    )

    # --- S3 -------------------------------------------------------------------------
    where = {"LocationConstraint": RECORDS_REGION}
    # private-records now uses a real customer key (v1 names a key that does not exist)
    s3.put_bucket_encryption(
        Bucket=PRIVATE_RECORDS,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": made[RECORDS_KEY_ALIAS],
                    }
                }
            ]
        },
    )
    # Policies go on before the public access block (they are not public either way).
    s3.create_bucket(Bucket=PARTNER_SHARE, CreateBucketConfiguration=where)
    s3.put_bucket_policy(
        Bucket=PARTNER_SHARE,
        Policy=_doc(
            {
                "Sid": "PartnerRead",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{OTHER_ACCOUNT_ID}:root"},
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{PARTNER_SHARE}/*",
            }
        ),
    )
    _tidy_bucket(s3, PARTNER_SHARE, {"SSEAlgorithm": "AES256"})

    s3.create_bucket(Bucket=FINANCE, CreateBucketConfiguration=where)
    s3.put_bucket_policy(
        Bucket=FINANCE,
        Policy=_doc(
            {
                "Sid": "NotTheAdminUser",
                "Effect": "Deny",
                "Principal": {"AWS": admin_arn},
                "Action": "s3:*",
                "Resource": [f"arn:aws:s3:::{FINANCE}", f"arn:aws:s3:::{FINANCE}/*"],
            }
        ),
    )
    _tidy_bucket(s3, FINANCE, {"SSEAlgorithm": "AES256"})

    s3.create_bucket(Bucket=KMS_VAULT, CreateBucketConfiguration=where)
    _tidy_bucket(
        s3, KMS_VAULT, {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": made[VAULT_KEY_ALIAS]}
    )
    for b in (PARTNER_SHARE, FINANCE, KMS_VAULT):
        made[b] = f"arn:aws:s3:::{b}"

    # --- IAM --------------------------------------------------------------------------
    no_s3 = iam.create_policy(
        PolicyName=NO_S3_BOUNDARY,
        PolicyDocument=_doc({"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}),
    )["Policy"]["Arn"]
    read_only = iam.create_policy(
        PolicyName=READ_ONLY_BOUNDARY,
        PolicyDocument=_doc(
            {"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": "*"}
        ),
    )["Policy"]["Arn"]
    made[NO_S3_BOUNDARY], made[READ_ONLY_BOUNDARY] = no_s3, read_only

    iam.put_role_permissions_boundary(RoleName=AUDITOR_ROLE, PermissionsBoundary=read_only)

    iam.create_role(
        RoleName=BOUNDED_ROLE, AssumeRolePolicyDocument=SERVICE_TRUST, PermissionsBoundary=no_s3
    )
    iam.put_role_policy(
        RoleName=BOUNDED_ROLE,
        PolicyName="s3-read-write",
        PolicyDocument=_doc(
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*"}
        ),
    )

    iam.create_user(UserName=DEV_USER)  # no password, no keys
    rr_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/{REPORT_READER_ROLE}"
    iam.put_user_policy(
        UserName=DEV_USER,
        PolicyName="assume-report-reader",
        PolicyDocument=_doc({"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": rr_arn}),
    )
    iam.create_role(RoleName=REPORT_READER_ROLE, AssumeRolePolicyDocument=_trust({"AWS": dev_arn}))
    iam.put_role_policy(
        RoleName=REPORT_READER_ROLE,
        PolicyName="read-partner-share",
        PolicyDocument=_doc(
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{PARTNER_SHARE}/*",
            }
        ),
    )

    iam.create_role(RoleName=VAULT_READER_ROLE, AssumeRolePolicyDocument=SERVICE_TRUST)
    iam.put_role_policy(
        RoleName=VAULT_READER_ROLE,
        PolicyName="read-vault",
        PolicyDocument=_doc(
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{KMS_VAULT}/*"}
        ),
    )

    # vpn-reader may also decrypt with the records key, so its conditional read survives
    iam.put_role_policy(
        RoleName=VPN_READER_ROLE,
        PolicyName="records-key-decrypt",
        PolicyDocument=_doc(
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": made[RECORDS_KEY_ALIAS]}
        ),
    )
    made[DEV_USER] = dev_arn
    for r in (REPORT_READER_ROLE, BOUNDED_ROLE, VAULT_READER_ROLE):
        made[r] = f"arn:aws:iam::{ACCOUNT_ID}:role/{r}"

    # --- RDS (ap-south-1) ------------------------------------------------------------
    db = {
        "Engine": "postgres",
        "DBInstanceClass": "db.t3.micro",
        "AllocatedStorage": 20,
        "MasterUsername": "synthetic",
        "MasterUserPassword": FAKE_PASSWORD,
    }
    made[PUBLIC_DB] = rds.create_db_instance(
        DBInstanceIdentifier=PUBLIC_DB,
        PubliclyAccessible=True,
        StorageEncrypted=False,
        BackupRetentionPeriod=0,
        **db,
    )["DBInstance"]["DBInstanceArn"]
    made[PRIVATE_DB] = rds.create_db_instance(
        DBInstanceIdentifier=PRIVATE_DB,
        PubliclyAccessible=False,
        StorageEncrypted=True,
        KmsKeyId=made[RECORDS_KEY_ALIAS],
        BackupRetentionPeriod=7,
        DeletionProtection=True,
        EnableIAMDatabaseAuthentication=True,
        Tags=[{"Key": "env", "Value": "prod"}],
        **db,
    )["DBInstance"]["DBInstanceArn"]

    # --- CloudTrail (ap-south-1): one region only, log file validation off ---------------
    made[REGIONAL_TRAIL] = trail.create_trail(
        Name=REGIONAL_TRAIL,
        S3BucketName=ACCESS_LOGS,
        IsMultiRegionTrail=False,
        EnableLogFileValidation=False,
    )["TrailARN"]
    trail.put_event_selectors(
        TrailName=REGIONAL_TRAIL,
        EventSelectors=[{"ReadWriteType": "All", "IncludeManagementEvents": True}],
    )
    trail.start_logging(Name=REGIONAL_TRAIL)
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


def _event_service(service: str) -> str:
    return {"s3control": "s3-control"}.get(service, service)  # botocore event name


def deny_operation(
    sess: boto3.Session,
    service: str,
    operation: str,
    bucket: str | None = None,
    *,
    region: str | None = None,
    code: str = "AccessDenied",
) -> None:
    """Make `operation` (botocore name, e.g. "GetBucketTagging") answer `code`
    (AccessDenied by default) on clients made from `sess` afterwards; only for `bucket`
    and/or `region` when given. moto does not enforce IAM, so tests use this to simulate a
    refused call (or another AWS error code, such as UnsupportedOperationException)."""

    def fail(name: str) -> None:
        raise ClientError({"Error": {"Code": code, "Message": "Simulated by DataShield"}}, name)

    if region is None:

        def handler(params: dict[str, Any], model: Any, **_: Any) -> None:
            if bucket is None or params.get("Bucket") == bucket:
                fail(model.name)

        sess.events.register(
            f"before-parameter-build.{_event_service(service)}.{operation}", handler
        )
        return

    def regional(model: Any, request_signer: Any = None, **_: Any) -> None:
        if request_signer is not None and request_signer.region_name == region:
            fail(model.name)

    sess.events.register(f"before-call.{_event_service(service)}.{operation}", regional)


def patch_response(sess: boto3.Session, service: str, operation: str, patch: Any) -> None:
    """Fill a moto gap: call `patch(parsed_response, params)` on every answer to
    `operation` from clients made from `sess` afterwards, before the scanner sees it (for
    example, GetUser's PermissionsBoundary, which moto never returns)."""

    def handler(parsed: dict[str, Any], model: Any, **kwargs: Any) -> None:
        patch(parsed, kwargs.get("context", {}).get("ds_params", {}))

    def remember(params: dict[str, Any], context: dict[str, Any], **_: Any) -> None:
        context["ds_params"] = dict(params)

    name = _event_service(service)
    sess.events.register(f"before-parameter-build.{name}.{operation}", remember)
    sess.events.register(f"after-call.{name}.{operation}", handler)


@contextmanager
def synthetic_account(version: int = 1) -> Iterator[boto3.Session]:
    """moto mock with AWS managed policies + the synthetic account (version 1 or 2);
    yields a session."""
    with mock_aws(config=MOCK_CONFIG):
        sess = session()
        build_account(sess, version)
        yield sess


def synthetic_inventory(version: int = 1) -> dict[str, Any]:
    """Scan the synthetic account of `version` with app.cloud.aws (inventory schema_version
    = `version`; version 2 reads SCAN_REGIONS) and fill what moto cannot simulate."""
    if str(BACKEND) not in sys.path:
        sys.path.insert(0, str(BACKEND))
    from app.cloud.aws import scan

    with synthetic_account(version) as sess:
        if version == 1:
            return fill_unsimulated(scan(sess, ACCOUNT_ID, schema_version=1))
        return fill_unsimulated(scan(sess, ACCOUNT_ID, regions=SCAN_REGIONS, schema_version=2))


def answer_sheet(version: int = 1) -> dict[str, Any]:
    name = "answer_sheet.json" if version == 1 else f"answer_sheet_v{version}.json"
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def key_arns(inventory: dict[str, Any]) -> dict[str, str]:
    """alias -> key ARN, from a v2 inventory (moto makes key IDs random, so the answer
    sheet names keys by alias)."""
    out = {}
    for key in inventory.get("kms_keys") or []:
        for alias in key.get("aliases") or []:
            out[alias] = key["arn"]
    return out


def resolved_answer_sheet(inventory: dict[str, Any]) -> dict[str, Any]:
    """answer_sheet(2) with every `subject_alias` turned into that key's `subject_arn` in
    this inventory, so the sheet can be compared field by field."""
    sheet = answer_sheet(2)
    arns = key_arns(inventory)
    for item in sheet["findings"] + sheet["must_not_fire"]:
        if item.get("subject_alias"):
            item["subject_arn"] = arns[item["subject_alias"]]
    return sheet


if __name__ == "__main__":
    which = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    json.dump(synthetic_inventory(which), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
