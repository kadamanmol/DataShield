"""Assuming the customer's read-only role, and verifying it.

`assume` calls STS AssumeRole with DataShield's own credentials (the standard AWS
credential chain, or `base_session`) and the integration's external ID, and returns a
boto3 Session holding the short-lived role credentials. Nothing here stores or logs them.

`verify` checks that the assumed role belongs to the expected account, then makes one
cheap read per permission of the latest policy version to build the coverage report
(`permissions.policy_version(coverage)` tells whether the role has version 1 or 2). It
never reads object contents.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.cloud.aws.common import (
    BOTO_CONFIG,
    ORG_UNAVAILABLE_CODES,
    Recorder,
    call,
    error_code,
)
from app.cloud.aws.iam import REPORT_POLLS, credential_report
from app.cloud.aws.kms import NO_ROTATION_CODES
from app.cloud.aws.s3 import GLOBAL_REGION, region_from_location

ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")
EXTERNAL_ID = re.compile(r"^[\w+=,.@:/-]{2,1224}$")
SESSION_NAME = "datashield-scanner"
SESSION_SECONDS = 3600
# Used to probe IAM permissions when the account has no user/group/role to read: a name
# that cannot exist, so an allowed call answers NoSuchEntity and a refused one AccessDenied.
PROBE_NAME = "datashield-permission-probe-0000"


class AwsAccessError(Exception):
    """An AWS call needed to connect failed. Carries only the operation and the AWS error
    code (no message, request ID or ARN), safe to store and show."""

    def __init__(self, operation: str, code: str) -> None:
        super().__init__(f"{operation} failed: {code}")
        self.operation = operation
        self.code = code


class AccountMismatchError(Exception):
    """The assumed role is in a different account than the integration's account."""

    def __init__(self, expected: str, actual: str) -> None:
        super().__init__("the role belongs to a different AWS account")
        self.expected = expected
        self.actual = actual


def role_account(role_arn: str) -> str:
    m = ROLE_ARN.match(role_arn or "")
    if not m:
        raise ValueError("role_arn is not an IAM role ARN")
    return m.group(1)


def assume(
    role_arn: str,
    external_id: str,
    *,
    base_session: boto3.Session | None = None,
    config: Config = BOTO_CONFIG,
) -> boto3.Session:
    role_account(role_arn)
    if not EXTERNAL_ID.match(external_id or ""):
        raise ValueError("external_id is not valid")
    base = base_session or boto3.Session()
    sts = base.client("sts", region_name=GLOBAL_REGION, config=config)
    try:
        resp = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName=SESSION_NAME,
            ExternalId=external_id,
            DurationSeconds=SESSION_SECONDS,
        )
    except (ClientError, BotoCoreError) as exc:
        raise AwsAccessError("AssumeRole", error_code(exc)) from None
    creds = resp["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=GLOBAL_REGION,
    )


def caller_account(session: boto3.Session, *, config: Config = BOTO_CONFIG) -> str:
    sts = session.client("sts", region_name=GLOBAL_REGION, config=config)
    try:
        return str(sts.get_caller_identity()["Account"])
    except (ClientError, BotoCoreError) as exc:
        raise AwsAccessError("GetCallerIdentity", error_code(exc)) from None


@dataclass
class VerifyResult:
    ok: bool  # role reachable, right account, and every permission answered
    account_id: str | None  # the account the role is in (None if unknown)
    account_matches: bool
    error: str | None  # sanitised: "account_mismatch", or "<Operation>: <Code>"
    coverage: list[dict[str, str]] = field(default_factory=list)
    missing_permissions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _probe_s3(
    session: boto3.Session, account_id: str, rec: Recorder, *, config: Config = BOTO_CONFIG
) -> None:
    client = session.client("s3", region_name=GLOBAL_REGION, config=config)
    control = session.client("s3control", region_name=GLOBAL_REGION, config=config)
    call(
        rec,
        "s3control:GetPublicAccessBlock",
        control.get_public_access_block,
        absent={"NoSuchPublicAccessBlockConfiguration"},
        AccountId=account_id,
    )
    resp, _, err = call(rec, "s3:ListBuckets", client.list_buckets)
    buckets = [] if err else resp.get("Buckets", [])
    if not buckets:
        return  # bucket-level permissions stay not_tested: nothing to read them on
    name = buckets[0]["Name"]
    region = buckets[0].get("BucketRegion")
    if not region:
        loc, _, err = call(rec, "s3:GetBucketLocation", client.get_bucket_location, Bucket=name)
        region = GLOBAL_REGION if err else region_from_location(loc.get("LocationConstraint"))
    regional = session.client("s3", region_name=region, config=config)
    absent = {
        "NoSuchPublicAccessBlockConfiguration",
        "NoSuchBucketPolicy",
        "ServerSideEncryptionConfigurationNotFoundError",
        "NoSuchTagSet",
    }
    for op, method in (
        ("GetPublicAccessBlock", "get_public_access_block"),
        ("GetBucketPolicyStatus", "get_bucket_policy_status"),
        ("GetBucketPolicy", "get_bucket_policy"),
        ("GetBucketAcl", "get_bucket_acl"),
        ("GetBucketEncryption", "get_bucket_encryption"),
        ("GetBucketVersioning", "get_bucket_versioning"),
        ("GetBucketLogging", "get_bucket_logging"),
        ("GetBucketTagging", "get_bucket_tagging"),
    ):
        call(rec, f"s3:{op}", getattr(regional, method), absent=absent, Bucket=name)


def _first(rec: Recorder, op: str, fn: Callable[..., Any], key: str, name_key: str) -> str:
    resp, _, err = call(rec, op, fn, MaxItems=1)
    items = [] if err else resp.get(key, [])
    return items[0][name_key] if items else PROBE_NAME


def _probe_iam(
    session: boto3.Session,
    rec: Recorder,
    *,
    config: Config = BOTO_CONFIG,
    poll_credential_report: bool = True,
) -> None:
    iam = session.client("iam", config=config)
    nse = {"NoSuchEntity"}
    user = _first(rec, "iam:ListUsers", iam.list_users, "Users", "UserName")
    group = _first(rec, "iam:ListGroups", iam.list_groups, "Groups", "GroupName")
    role = _first(rec, "iam:ListRoles", iam.list_roles, "Roles", "RoleName")
    for op, fn, kwargs in (
        ("iam:GetUser", iam.get_user, {"UserName": user}),
        ("iam:ListGroupsForUser", iam.list_groups_for_user, {"UserName": user}),
        ("iam:ListAttachedUserPolicies", iam.list_attached_user_policies, {"UserName": user}),
        ("iam:ListUserPolicies", iam.list_user_policies, {"UserName": user}),
        ("iam:GetUserPolicy", iam.get_user_policy, {"UserName": user, "PolicyName": PROBE_NAME}),
        ("iam:ListAccessKeys", iam.list_access_keys, {"UserName": user}),
        ("iam:ListMFADevices", iam.list_mfa_devices, {"UserName": user}),
        ("iam:GetLoginProfile", iam.get_login_profile, {"UserName": user}),
        ("iam:ListAttachedGroupPolicies", iam.list_attached_group_policies, {"GroupName": group}),
        ("iam:ListGroupPolicies", iam.list_group_policies, {"GroupName": group}),
        (
            "iam:GetGroupPolicy",
            iam.get_group_policy,
            {"GroupName": group, "PolicyName": PROBE_NAME},
        ),
        ("iam:GetRole", iam.get_role, {"RoleName": role}),
        ("iam:ListAttachedRolePolicies", iam.list_attached_role_policies, {"RoleName": role}),
        ("iam:ListRolePolicies", iam.list_role_policies, {"RoleName": role}),
        ("iam:GetRolePolicy", iam.get_role_policy, {"RoleName": role, "PolicyName": PROBE_NAME}),
        (
            "iam:GetPolicy",
            iam.get_policy,
            {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
        ),
        (
            "iam:GetPolicyVersion",
            iam.get_policy_version,
            {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess", "VersionId": "v1"},
        ),
    ):
        call(rec, op, fn, absent=nse, **kwargs)
    # GetAccessKeyLastUsed needs a real key ID; it is checked only by a scan.
    # On verify (poll_credential_report=False) we only probe the permission, never wait out
    # the report generation, so the verify budget is not spent on it.
    polls = REPORT_POLLS if poll_credential_report else 1
    credential_report(iam, rec, polls=polls, mark_not_ready=poll_credential_report)


def _probe_v2(
    session: boto3.Session, account_id: str, rec: Recorder, *, config: Config = BOTO_CONFIG
) -> None:
    """One cheap read per policy version 2 permission, in us-east-1 (no data is kept)."""
    ec2 = session.client("ec2", region_name=GLOBAL_REGION, config=config)
    call(rec, "ec2:DescribeRegions", ec2.describe_regions, AllRegions=False)
    rds = session.client("rds", region_name=GLOBAL_REGION, config=config)
    call(rec, "rds:DescribeDBInstances", rds.describe_db_instances, MaxRecords=20)

    kms = session.client("kms", region_name=GLOBAL_REGION, config=config)
    call(rec, "kms:ListAliases", kms.list_aliases, Limit=1)
    resp, _, err = call(rec, "kms:ListKeys", kms.list_keys, Limit=10)
    for key in [] if err else resp.get("Keys", []):
        meta, _, err = call(rec, "kms:DescribeKey", kms.describe_key, KeyId=key["KeyId"])
        if err or meta.get("KeyMetadata", {}).get("KeyManager") != "CUSTOMER":
            continue  # AWS managed keys: rotation and policy are not read
        call(
            rec,
            "kms:GetKeyRotationStatus",
            kms.get_key_rotation_status,
            absent=NO_ROTATION_CODES,
            KeyId=key["KeyId"],
        )
        call(rec, "kms:GetKeyPolicy", kms.get_key_policy, KeyId=key["KeyId"], PolicyName="default")
        break

    trail = session.client("cloudtrail", region_name=GLOBAL_REGION, config=config)
    resp, _, err = call(
        rec, "cloudtrail:DescribeTrails", trail.describe_trails, includeShadowTrails=True
    )
    trails = [] if err else resp.get("trailList", [])
    if trails:
        arn, home = trails[0]["TrailARN"], trails[0].get("HomeRegion") or GLOBAL_REGION
        home_client = session.client("cloudtrail", region_name=home, config=config)
        call(rec, "cloudtrail:GetTrailStatus", home_client.get_trail_status, Name=arn)
        call(rec, "cloudtrail:GetEventSelectors", home_client.get_event_selectors, TrailName=arn)

    org = session.client("organizations", region_name=GLOBAL_REGION, config=config)
    _, unavailable, err = call(
        rec,
        "organizations:DescribeOrganization",
        org.describe_organization,
        unavailable=ORG_UNAVAILABLE_CODES,
    )
    if unavailable or err:
        return  # the other Organizations permissions stay not_tested
    call(
        rec,
        "organizations:ListParents",
        org.list_parents,
        unavailable=ORG_UNAVAILABLE_CODES,
        ChildId=account_id,
    )
    resp, unavailable, err = call(
        rec,
        "organizations:ListPolicies",
        org.list_policies,
        unavailable=ORG_UNAVAILABLE_CODES,
        Filter="SERVICE_CONTROL_POLICY",
    )
    policies = [] if (unavailable or err) else resp.get("Policies", [])
    if policies:
        pid = policies[0]["Id"]
        call(rec, "organizations:ListTargetsForPolicy", org.list_targets_for_policy, PolicyId=pid)
        call(rec, "organizations:DescribePolicy", org.describe_policy, PolicyId=pid)


def verify(
    session: boto3.Session,
    expected_account_id: str,
    *,
    config: Config = BOTO_CONFIG,
    poll_credential_report: bool = True,
) -> VerifyResult:
    """Account match + coverage. Never raises for AWS errors: they come back in `error`.

    `config` bounds every probe call (connect.verify_account passes VERIFY_BOTO_CONFIG, with
    short timeouts and few retries, so a single stuck call finishes near the verify budget
    instead of leaving the worker thread retrying for minutes). poll_credential_report=False
    (the verify path) probes the report permission without waiting out its generation.
    """
    try:
        actual = caller_account(session, config=config)
    except AwsAccessError as exc:
        return VerifyResult(False, None, False, f"{exc.operation}: {exc.code}")
    if actual != expected_account_id:
        return VerifyResult(False, actual, False, "account_mismatch")
    rec = Recorder()
    _probe_s3(session, actual, rec, config=config)
    _probe_iam(session, rec, config=config, poll_credential_report=poll_credential_report)
    _probe_v2(session, actual, rec, config=config)
    coverage = rec.coverage()
    missing = [c["permission"] for c in coverage if c["status"] in ("denied", "error")]
    return VerifyResult(
        ok=not missing,
        account_id=actual,
        account_matches=True,
        error=None,
        coverage=coverage,
        missing_permissions=missing,
    )
