"""AWS Organizations collector: the service control policies (SCPs) that apply to the
scanned account, for the effective access engine.

Only the management account and a delegated administrator can read SCPs, so for most
accounts this returns None (`organization: null` in the inventory): AWS answers
AWSOrganizationsNotInUseException or AccessDeniedException, which are "not available
here", not a failed scan. When it can read them:

    {"id": "o-...", "is_management_account": bool,
     "account_path": ["r-...", "ou-...", "<account id>"],     # root first, account last
     "scps": [{"id", "name", "aws_managed", "document", "attached_to": [...]}]}

Only SCPs attached somewhere on the account's path are kept, and `attached_to` lists only
the path targets they are attached to (other accounts and OUs of the organization are not
stored). A document that could not be read is None and the error is recorded (partial).
"""

from __future__ import annotations

import json
from typing import Any

import boto3

from app.cloud.aws.common import (
    BOTO_CONFIG,
    ORG_DEEP_UNAVAILABLE_CODES,
    ORG_UNAVAILABLE_CODES,
    Recorder,
    call,
    paginate,
)

ORG_REGION = "us-east-1"
SCP = "SERVICE_CONTROL_POLICY"
MAX_DEPTH = 8  # AWS allows OUs five levels deep under the root


def account_path(client: Any, rec: Recorder, account_id: str) -> list[str] | None:
    path = [account_id]
    child = account_id
    for _ in range(MAX_DEPTH):
        parents, err = paginate(
            rec,
            client,
            "list_parents",
            "organizations:ListParents",
            "Parents",
            resource=f"organization/{child}",
            unavailable=ORG_DEEP_UNAVAILABLE_CODES,
            ChildId=child,
        )
        if err or not parents:
            return None
        parent = parents[0]
        path.insert(0, parent["Id"])
        if parent.get("Type") == "ROOT":
            return path
        child = parent["Id"]
    return None


def collect_organization(
    session: boto3.Session, account_id: str, rec: Recorder
) -> dict[str, Any] | None:
    client = session.client("organizations", region_name=ORG_REGION, config=BOTO_CONFIG)
    resp, unavailable, err = call(
        rec,
        "organizations:DescribeOrganization",
        client.describe_organization,
        unavailable=ORG_UNAVAILABLE_CODES,
        resource="organization",
    )
    if err or unavailable:
        return None
    org = resp.get("Organization", {})
    path = account_path(client, rec, account_id)
    if path is None:
        return None
    summaries, err = paginate(
        rec,
        client,
        "list_policies",
        "organizations:ListPolicies",
        "Policies",
        resource="organization",
        unavailable=ORG_DEEP_UNAVAILABLE_CODES,
        Filter=SCP,
    )
    if err:
        return None
    on_path = set(path)
    scps = []
    for summary in sorted(summaries, key=lambda s: s["Id"]):
        pid = summary["Id"]
        targets, err = paginate(
            rec,
            client,
            "list_targets_for_policy",
            "organizations:ListTargetsForPolicy",
            "Targets",
            resource=f"policy/{pid}",
            unavailable=ORG_DEEP_UNAVAILABLE_CODES,
            PolicyId=pid,
        )
        attached = [t["TargetId"] for t in targets if t.get("TargetId") in on_path]
        if err:
            return None  # cannot tell which SCPs apply: unknown, not "none"
        if not attached:
            continue
        resp, _, err = call(
            rec,
            "organizations:DescribePolicy",
            client.describe_policy,
            resource=f"policy/{pid}",
            PolicyId=pid,
        )
        document = None
        if not err:
            try:
                document = json.loads(resp["Policy"].get("Content") or "")
            except ValueError:
                document = None
        scps.append(
            {
                "id": pid,
                "name": summary.get("Name"),
                "aws_managed": bool(summary.get("AwsManaged")),
                "document": document if isinstance(document, dict) else None,
                "attached_to": sorted(attached, key=path.index),
            }
        )
    return {
        "id": org.get("Id"),
        "is_management_account": org.get("MasterAccountId") == account_id,
        "account_path": path,
        "scps": scps,
    }
