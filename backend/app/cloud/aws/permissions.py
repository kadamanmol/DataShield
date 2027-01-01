"""The read-only permissions the scanner uses, what each one is for, and which AWS API
operation needs which IAM action. policy_v1.json must grant exactly these actions (a unit
test checks it against the calls a real scan makes).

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
    Permission("iam:GetRole", "Role last used", ("iam:GetRole",)),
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
)

ACTION_FOR_OPERATION: dict[str, str] = {
    op: perm.action for perm in PERMISSIONS for op in perm.operations
}

# Calls that need no IAM permission at all.
UNPERMISSIONED_OPERATIONS = frozenset({"sts:GetCallerIdentity", "sts:AssumeRole"})


def required_actions() -> list[str]:
    return sorted({p.action for p in PERMISSIONS})
