"""One full scan of an AWS account: `scan(session, account_id)` returns the inventory dict
(schema_version 1, see docs/product/features/aws-scanner-v1.md).

Values that could not be read are None, never a guess. `partial` is true when any call hit
a permission or API error the scanner could not work around; those errors are listed per
bucket (`buckets[].errors`) and, for every resource, in the top-level `errors` list
({"service", "operation", "code", "resource"}; resources are this account's own ARNs or
names). `coverage` says, per permission in the read-only policy, whether the scan could use
it. `reach` comes from app.cloud.aws.reach.bucket_reach.
"""

from __future__ import annotations

from typing import Any

import boto3

from app.cloud.aws.common import SCANNER_VERSION, SCHEMA_VERSION, Recorder, now_iso
from app.cloud.aws.iam import collect_iam
from app.cloud.aws.reach import bucket_reach
from app.cloud.aws.s3 import account_public_access_block, collect_buckets
from app.cloud.aws.session import AccountMismatchError, caller_account


def scan(session: boto3.Session, account_id: str) -> dict[str, Any]:
    """Scan the account the session belongs to. Raises AccountMismatchError if that is not
    `account_id`, and AwsAccessError if the session cannot even identify itself; every
    other AWS error is recorded and makes the result partial."""
    actual = caller_account(session)
    if actual != account_id:
        raise AccountMismatchError(account_id, actual)

    scanned_at = now_iso()
    rec = Recorder()
    account_pab = account_public_access_block(session, account_id, rec)
    buckets = collect_buckets(session, rec)
    iam = collect_iam(session, rec)

    inventory: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "scanner_version": SCANNER_VERSION,
        "account_id": account_id,
        "scanned_at": scanned_at,
        "partial": False,
        "coverage": [],
        "account": {"s3_public_access_block": account_pab, "root": iam["root"]},
        "buckets": buckets,
        "users": iam["users"],
        "groups": iam["groups"],
        "roles": iam["roles"],
        "policies": iam["policies"],
        "reach": [],
        "errors": [],
    }
    inventory["reach"] = [r.to_dict() for r in bucket_reach(inventory)]
    inventory["partial"] = rec.partial
    inventory["coverage"] = rec.coverage()
    inventory["errors"] = rec.errors
    return inventory
