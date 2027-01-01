"""The read-only permissions the scanner uses, what each one is for, and which AWS API
operation needs which IAM action. policy_v<N>.json must grant exactly the actions of
permission set N (`permissions(N)`; a unit test checks it against the calls a real scan
makes). Set 1 is S3 and IAM; set 2 adds RDS, KMS, CloudTrail, regions, Organizations and
permissions boundaries (docs/product/features/wave-2-contract.md).

Operation keys are "service:Operation" as botocore names them (the s3 and s3control
services both have a GetPublicAccessBlock operation, hence the prefix).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Permission:
    action: str  # IAM action, as written in policy_v1.json
    feature: str  # what stops working without it (shown in the coverage report)
    operations: tuple[str, ...]  # botocore operations that need it
    since: int = 1  # the first policy version that grants it


PERMISSIONS: tuple[Permission, ...] = (
    Permission("s3:ListAllMyBuckets", "Bucket inventory", ("s3:ListBuckets",)),
    Permission("s3:GetBucketLocation", "Bucket region", ("s3:GetBucketLocation",)),
    Permission(
        "s3:GetAccountPublicAccessBlock",
        "Account-level public access block",
        ("s3control:GetPublicAccessBlock",),
    ),
    Permission(
        "s3:GetBucketPublicAccessBlock",
        "Bucket public access block",
        ("s3:GetPublicAccessBlock",),
    ),
    Permission("s3:GetBucketPolicyStatus", "Public bucket check", ("s3:GetBucketPolicyStatus",)),
    Permission(
        "s3:GetBucketPolicy",
        "Public bucket check (fallback when policy status is unavailable)",
        ("s3:GetBucketPolicy",),
    ),
    Permission("s3:GetBucketAcl", "Public ACL check", ("s3:GetBucketAcl",)),
    Permission("s3:GetEncryptionConfiguration", "Bucket encryption", ("s3:GetBucketEncryption",)),
    Permission("s3:GetBucketVersioning", "Bucket versioning", ("s3:GetBucketVersioning",)),
    Permission("s3:GetBucketLogging", "Bucket access logging", ("s3:GetBucketLogging",)),
    Permission("s3:GetBucketTagging", "Bucket tags (owner, environment)", ("s3:GetBucketTagging",)),
    Permission("iam:ListUsers", "IAM users", ("iam:ListUsers",)),
    Permission("iam:ListGroups", "IAM groups", ("iam:ListGroups",)),
    Permission("iam:ListRoles", "IAM roles", ("iam:ListRoles",)),
    Permission("iam:GetRole", "Role last used and permissions boundary", ("iam:GetRole",)),
    Permission("iam:ListGroupsForUser", "Group membership", ("iam:ListGroupsForUser",)),
    Permission(
        "iam:ListAttachedUserPolicies", "User managed policies", ("iam:ListAttachedUserPolicies",)
    ),
    Permission("iam:ListUserPolicies", "User inline policies", ("iam:ListUserPolicies",)),
    Permission("iam:GetUserPolicy", "User inline policies", ("iam:GetUserPolicy",)),
    Permission(
        "iam:ListAttachedGroupPolicies",
        "Group managed policies",
        ("iam:ListAttachedGroupPolicies",),
    ),
    Permission("iam:ListGroupPolicies", "Group inline policies", ("iam:ListGroupPolicies",)),
    Permission("iam:GetGroupPolicy", "Group inline policies", ("iam:GetGroupPolicy",)),
    Permission(
        "iam:ListAttachedRolePolicies", "Role managed policies", ("iam:ListAttachedRolePolicies",)
    ),
    Permission("iam:ListRolePolicies", "Role inline policies", ("iam:ListRolePolicies",)),
    Permission("iam:GetRolePolicy", "Role inline policies", ("iam:GetRolePolicy",)),
    Permission("iam:GetPolicy", "Managed policy documents", ("iam:GetPolicy",)),
    Permission("iam:GetPolicyVersion", "Managed policy documents", ("iam:GetPolicyVersion",)),
    Permission("iam:ListAccessKeys", "Access keys", ("iam:ListAccessKeys",)),
    Permission(
        "iam:GetAccessKeyLastUsed", "Unused access key check", ("iam:GetAccessKeyLastUsed",)
    ),
    Permission(
        "iam:GenerateCredentialReport",
        "Root and console MFA checks (credential report)",
        ("iam:GenerateCredentialReport",),
    ),
    Permission(
        "iam:GetCredentialReport",
        "Root and console MFA checks (credential report)",
        ("iam:GetCredentialReport",),
    ),
    Permission(
        "iam:ListMFADevices",
        "Console MFA check (used when the credential report is unavailable)",
        ("iam:ListMFADevices",),
    ),
    Permission(
        "iam:GetLoginProfile",
        "Console password check (used when the credential report is unavailable)",
        ("iam:GetLoginProfile",),
    ),
    # --- policy version 2 -------------------------------------------------------------
    Permission("iam:GetUser", "User permissions boundary", ("iam:GetUser",), 2),
    Permission(
        "ec2:DescribeRegions",
        "Region list (used when the account has no regions set)",
        ("ec2:DescribeRegions",),
        2,
    ),
    Permission("rds:DescribeDBInstances", "Database inventory", ("rds:DescribeDBInstances",), 2),
    Permission("kms:ListKeys", "Encryption key inventory", ("kms:ListKeys",), 2),
    Permission("kms:DescribeKey", "Key state and owner", ("kms:DescribeKey",), 2),
    Permission("kms:GetKeyRotationStatus", "Key rotation check", ("kms:GetKeyRotationStatus",), 2),
    Permission("kms:GetKeyPolicy", "Who can use a key (key policy)", ("kms:GetKeyPolicy",), 2),
    Permission("kms:ListAliases", "Key names (aliases)", ("kms:ListAliases",), 2),
    Permission(
        "cloudtrail:DescribeTrails", "Audit trail inventory", ("cloudtrail:DescribeTrails",), 2
    ),
    Permission(
        "cloudtrail:GetTrailStatus", "Audit trail logging check", ("cloudtrail:GetTrailStatus",), 2
    ),
    Permission(
        "cloudtrail:GetEventSelectors",
        "Audit trail management events check",
        ("cloudtrail:GetEventSelectors",),
        2,
    ),
    Permission(
        "organizations:DescribeOrganization",
        "Service control policies (management account or delegated admin only)",
        ("organizations:DescribeOrganization",),
        2,
    ),
    Permission(
        "organizations:ListPolicies",
        "Service control policies (management account or delegated admin only)",
        ("organizations:ListPolicies",),
        2,
    ),
    Permission(
        "organizations:DescribePolicy",
        "Service control policies (management account or delegated admin only)",
        ("organizations:DescribePolicy",),
        2,
    ),
    Permission(
        "organizations:ListTargetsForPolicy",
        "Service control policies (management account or delegated admin only)",
        ("organizations:ListTargetsForPolicy",),
        2,
    ),
    Permission(
        "organizations:ListParents",
        "Service control policies (management account or delegated admin only)",
        ("organizations:ListParents",),
        2,
    ),
)

POLICY_VERSIONS = (1, 2)
LATEST_POLICY_VERSION = 2

ACTION_FOR_OPERATION: dict[str, str] = {
    op: perm.action for perm in PERMISSIONS for op in perm.operations
}

# Calls that need no IAM permission at all.
UNPERMISSIONED_OPERATIONS = frozenset({"sts:GetCallerIdentity", "sts:AssumeRole"})


def permissions(version: int = LATEST_POLICY_VERSION) -> tuple[Permission, ...]:
    """The permissions of policy version `version` (each version includes the ones before)."""
    if version not in POLICY_VERSIONS:
        raise ValueError(f"unknown policy version {version!r}")
    return tuple(p for p in PERMISSIONS if p.since <= version)


def required_actions(version: int = LATEST_POLICY_VERSION) -> list[str]:
    return sorted({p.action for p in permissions(version)})


def policy_version(coverage: list[dict[str, str]]) -> int:
    """Which policy version a role grants, from a verify coverage report: 2 when none of the
    version 2 permissions was refused ("denied" or "error") or left out of the report (a
    report made before version 2 existed), else 1. Organizations calls that AWS refuses
    because the account is not the management account (the usual case) show as
    "not_tested", never as refused, so they do not lower the version."""
    status = {c.get("permission"): c.get("status") for c in coverage}
    for perm in PERMISSIONS:
        if perm.since == 2 and status.get(perm.action) in (None, "denied", "error"):
            return 1
    return 2
