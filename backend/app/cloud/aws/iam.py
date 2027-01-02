"""IAM collector: users (with groups, policies, access keys, password and MFA), groups,
roles (with trust policies), the documents of every attached managed and inline policy,
and root account facts from the credential report.

Policy keys used throughout the inventory: a managed policy is keyed by its ARN, an inline
policy by "user/<name>/<policy>", "group/<name>/<policy>" or "role/<name>/<policy>".

Access keys are kept as their last 4 characters only. The credential report is parsed in
memory and only the fields below are kept. If the report is unavailable, password and MFA
come from GetLoginProfile / ListMFADevices instead and root facts stay None.

Schema version 2 adds `permissions_boundary_arn` to users (from GetUser: ListUsers does not
return it) and roles (from GetRole): None when there is no boundary, the key left out when
it could not be read. Boundary policy documents go into `policies` like attached ones.
"""

from __future__ import annotations

import csv
import io
import time
from collections.abc import Callable
from typing import Any

import boto3

from app.cloud.aws.common import BOTO_CONFIG, Recorder, call, iso, paginate, policy_document

ROOT_USER = "<root_account>"
# Test seam: the wait between GenerateCredentialReport polls.
sleep: Callable[[float], None] = time.sleep
REPORT_POLLS = 10
# Test seam: page size for IAM list calls (None lets AWS choose, up to 1000 for IAM).
PAGE_SIZE: int | None = None


def _bool(value: str | None) -> bool | None:
    if value in ("true", "TRUE", "True"):
        return True
    if value in ("false", "FALSE", "False"):
        return False
    return None


def _date(value: str | None) -> str | None:
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    try:
        return iso(value)
    except ValueError:
        return None


def is_aws_managed(policy_arn: str) -> bool:
    return ":iam::aws:policy/" in policy_arn


def credential_report(
    client: Any, rec: Recorder, *, polls: int = REPORT_POLLS, mark_not_ready: bool = True
) -> dict[str, dict[str, str]] | None:
    """The credential report as {arn or "<root_account>": row}, or None if unavailable.

    `polls` bounds how many times GenerateCredentialReport is polled for completion. The
    scan polls the default (waiting for the report); verify passes polls=1, mark_not_ready=
    False, so it tests the (cheap) GenerateCredentialReport permission without waiting out the
    ~37.5s generation that would otherwise blow the 30s verify budget — GetCredentialReport
    is then left not_tested ("not checked yet") rather than recorded as a failure.
    """
    for attempt in range(polls):
        resp, _, err = call(rec, "iam:GenerateCredentialReport", client.generate_credential_report)
        if err:
            return None
        if resp.get("State") == "COMPLETE":
            break
        if attempt + 1 < polls:
            sleep(min(0.5 * (2**attempt), 5.0))
    else:
        if mark_not_ready:
            rec.refused("iam:GenerateCredentialReport", "ReportNotReady")
        return None
    resp, _, err = call(rec, "iam:GetCredentialReport", client.get_credential_report)
    if err:
        return None
    content = resp.get("Content", b"")
    text = content.decode("utf-8") if isinstance(content, bytes) else str(content)
    rows: dict[str, dict[str, str]] = {}
    for row in csv.DictReader(io.StringIO(text)):
        key = ROOT_USER if row.get("user") == ROOT_USER else row.get("arn", "")
        rows[key] = row
    return rows


def root_facts(report: dict[str, dict[str, str]] | None) -> dict[str, bool | None]:
    row = (report or {}).get(ROOT_USER)
    if not row:
        return {"mfa_active": None, "access_keys_active": None}
    k1, k2 = _bool(row.get("access_key_1_active")), _bool(row.get("access_key_2_active"))
    keys = None if k1 is None and k2 is None else bool(k1 or k2)
    return {"mfa_active": _bool(row.get("mfa_active")), "access_keys_active": keys}


class _Policies:
    """Collects policy documents into the inventory's `policies` map."""

    def __init__(self, client: Any, rec: Recorder) -> None:
        self.client, self.rec = client, rec
        self.docs: dict[str, dict[str, Any]] = {}

    def managed(self, arns: list[str]) -> None:
        for arn in arns:
            if arn in self.docs:
                continue
            name = arn.rsplit("/", 1)[-1]
            entry: dict[str, Any] = {
                "name": name,
                "aws_managed": is_aws_managed(arn),
                "document": None,
            }
            self.docs[arn] = entry
            resp, _, err = call(
                self.rec, "iam:GetPolicy", self.client.get_policy, resource=arn, PolicyArn=arn
            )
            if err:
                continue
            policy = resp["Policy"]
            entry["name"] = policy.get("PolicyName", name)
            version, _, err = call(
                self.rec,
                "iam:GetPolicyVersion",
                self.client.get_policy_version,
                resource=arn,
                PolicyArn=arn,
                VersionId=policy["DefaultVersionId"],
            )
            if not err:
                entry["document"] = policy_document(version["PolicyVersion"].get("Document"))

    def inline(self, kind: str, owner: str, list_method: str, get_method: str) -> list[str]:
        """Reads the inline policies of one user, group or role; returns their keys."""
        owner_arg = {"user": "UserName", "group": "GroupName", "role": "RoleName"}[kind]
        op = {"user": "User", "group": "Group", "role": "Role"}[kind]
        names, _ = paginate(
            self.rec,
            self.client,
            list_method,
            f"iam:List{op}Policies",
            "PolicyNames",
            resource=f"{kind}/{owner}",
            page_size=PAGE_SIZE,
            **{owner_arg: owner},
        )
        keys = []
        for name in names:
            key = f"{kind}/{owner}/{name}"
            keys.append(key)
            resp, _, err = call(
                self.rec,
                f"iam:Get{op}Policy",
                getattr(self.client, get_method),
                resource=key,
                **{owner_arg: owner, "PolicyName": name},
            )
            self.docs[key] = {
                "name": name,
                "aws_managed": False,
                "document": None if err else policy_document(resp.get("PolicyDocument")),
            }
        return keys


def _attached(rec: Recorder, client: Any, kind: str, owner: str) -> list[str]:
    op = {"user": "User", "group": "Group", "role": "Role"}[kind]
    owner_arg = {"user": "UserName", "group": "GroupName", "role": "RoleName"}[kind]
    items, _ = paginate(
        rec,
        client,
        f"list_attached_{kind}_policies",
        f"iam:ListAttached{op}Policies",
        "AttachedPolicies",
        resource=f"{kind}/{owner}",
        page_size=PAGE_SIZE,
        **{owner_arg: owner},
    )
    return sorted(p["PolicyArn"] for p in items)


def _access_keys(rec: Recorder, client: Any, user: str) -> list[dict[str, Any]]:
    items, _ = paginate(
        rec,
        client,
        "list_access_keys",
        "iam:ListAccessKeys",
        "AccessKeyMetadata",
        resource=f"user/{user}",
        page_size=PAGE_SIZE,
        UserName=user,
    )
    keys = []
    for item in items:
        last4 = item["AccessKeyId"][-4:]
        resp, _, err = call(
            rec,
            "iam:GetAccessKeyLastUsed",
            client.get_access_key_last_used,
            resource=f"user/{user}/key/{last4}",
            AccessKeyId=item["AccessKeyId"],
        )
        last_used = None if err else iso(resp.get("AccessKeyLastUsed", {}).get("LastUsedDate"))
        keys.append(
            {
                "key_id_last4": last4,
                "status": item.get("Status"),
                "created_at": iso(item.get("CreateDate")),
                "last_used_at": last_used,
            }
        )
    return sorted(keys, key=lambda k: (k["created_at"] or "", k["key_id_last4"]))


def _password_and_mfa(
    rec: Recorder, client: Any, user: dict[str, Any], report: dict | None
) -> tuple[bool | None, bool | None, str | None]:
    """(password_enabled, mfa_active, password_last_used_at)."""
    last_used = iso(user.get("PasswordLastUsed"))
    row = (report or {}).get(user["Arn"])
    if row is not None:
        return (
            _bool(row.get("password_enabled")),
            _bool(row.get("mfa_active")),
            last_used or _date(row.get("password_last_used")),
        )
    name = user["UserName"]
    _, absent, err = call(
        rec,
        "iam:GetLoginProfile",
        client.get_login_profile,
        absent={"NoSuchEntity"},
        resource=f"user/{name}",
        UserName=name,
    )
    password = None if err else not absent
    devices, err = paginate(
        rec,
        client,
        "list_mfa_devices",
        "iam:ListMFADevices",
        "MFADevices",
        resource=f"user/{name}",
        UserName=name,
    )
    mfa = None if err else bool(devices)
    return password, mfa, last_used


def _boundary(response: dict[str, Any], key: str) -> str | None:
    return (response.get(key, {}).get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")


def collect_iam(session: boto3.Session, rec: Recorder, version: int = 1) -> dict[str, Any]:
    """Returns {"users", "groups", "roles", "policies", "root"}; a list is None when IAM
    refused to list it at all. `version` is the inventory schema version."""
    client = session.client("iam", config=BOTO_CONFIG)
    policies = _Policies(client, rec)
    report = credential_report(client, rec)

    raw_users, err = paginate(
        rec, client, "list_users", "iam:ListUsers", "Users", page_size=PAGE_SIZE
    )
    users: list[dict[str, Any]] | None = None if (err and not raw_users) else []
    for u in sorted(raw_users, key=lambda u: u["UserName"]):
        name = u["UserName"]
        groups, _ = paginate(
            rec,
            client,
            "list_groups_for_user",
            "iam:ListGroupsForUser",
            "Groups",
            resource=f"user/{name}",
            page_size=PAGE_SIZE,
            UserName=name,
        )
        attached = _attached(rec, client, "user", name)
        policies.managed(attached)
        password, mfa, password_last_used = _password_and_mfa(rec, client, u, report)
        boundary: dict[str, Any] = {}
        if version >= 2:
            resp, _, err = call(
                rec, "iam:GetUser", client.get_user, resource=f"user/{name}", UserName=name
            )
            if not err:
                boundary["permissions_boundary_arn"] = _boundary(resp, "User")
                policies.managed([a for a in boundary.values() if a])
        users.append(  # type: ignore[union-attr]
            {
                "name": name,
                "arn": u["Arn"],
                "id": u.get("UserId"),
                "created_at": iso(u.get("CreateDate")),
                "password_enabled": password,
                "password_last_used_at": password_last_used,
                "mfa_active": mfa,
                "access_keys": _access_keys(rec, client, name),
                "groups": sorted(g["GroupName"] for g in groups),
                "attached_policy_arns": attached,
                "inline_policy_keys": policies.inline(
                    "user", name, "list_user_policies", "get_user_policy"
                ),
                **boundary,
            }
        )

    raw_groups, err = paginate(
        rec, client, "list_groups", "iam:ListGroups", "Groups", page_size=PAGE_SIZE
    )
    groups: list[dict[str, Any]] | None = None if (err and not raw_groups) else []
    for g in sorted(raw_groups, key=lambda g: g["GroupName"]):
        name = g["GroupName"]
        attached = _attached(rec, client, "group", name)
        policies.managed(attached)
        groups.append(  # type: ignore[union-attr]
            {
                "name": name,
                "arn": g["Arn"],
                "attached_policy_arns": attached,
                "inline_policy_keys": policies.inline(
                    "group", name, "list_group_policies", "get_group_policy"
                ),
            }
        )

    raw_roles, err = paginate(
        rec, client, "list_roles", "iam:ListRoles", "Roles", page_size=PAGE_SIZE
    )
    roles: list[dict[str, Any]] | None = None if (err and not raw_roles) else []
    for r in sorted(raw_roles, key=lambda r: r["RoleName"]):
        name = r["RoleName"]
        resp, _, err = call(
            rec, "iam:GetRole", client.get_role, resource=f"role/{name}", RoleName=name
        )
        last_used = None if err else iso(resp["Role"].get("RoleLastUsed", {}).get("LastUsedDate"))
        boundary = {}
        if version >= 2 and not err:
            boundary["permissions_boundary_arn"] = _boundary(resp, "Role")
            policies.managed([a for a in boundary.values() if a])
        attached = _attached(rec, client, "role", name)
        policies.managed(attached)
        roles.append(  # type: ignore[union-attr]
            {
                "name": name,
                "arn": r["Arn"],
                "id": r.get("RoleId"),
                "created_at": iso(r.get("CreateDate")),
                "last_used_at": last_used,
                "service_linked": r.get("Path", "").startswith("/aws-service-role/"),
                "trust_policy": policy_document(r.get("AssumeRolePolicyDocument")),
                "attached_policy_arns": attached,
                "inline_policy_keys": policies.inline(
                    "role", name, "list_role_policies", "get_role_policy"
                ),
                **boundary,
            }
        )

    return {
        "users": users,
        "groups": groups,
        "roles": roles,
        "policies": dict(sorted(policies.docs.items())),
        "root": root_facts(report),
    }
