"""One full scan of an AWS account: `scan(session, account_id, *, regions=None)` returns
the inventory dict, schema_version 2 by default (docs/product/features/wave-2-contract.md;
version 1 in aws-scanner-v1.md).

Values that could not be read are None, never a guess. `partial` is true when any call hit
a permission or API error the scanner could not work around; those errors are listed per
resource (`buckets[].errors`, `kms_keys[].errors`, ...) and, for every resource, in the
top-level `errors` list ({"service", "operation", "code", "resource"}; resources are this
account's own ARNs or names, or "region/<name>"). `coverage` says, per permission in the
read-only policy, whether the scan could use it.

Version 2 adds bucket policies and KMS key ARNs, permissions boundaries, `regions`,
`rds_instances`, `kms_keys`, `trails` and `organization`, and leaves `reach` out (the
effective access engine, app.cloud.access, computes it). Version 1 (`schema_version=1`)
keeps its exact shape, with `reach` from app.cloud.aws.reach.bucket_reach.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import boto3

from app.cloud.aws.cloudtrail import collect_trails
from app.cloud.aws.common import SCANNER_VERSIONS, SCHEMA_VERSION, Recorder, now_iso
from app.cloud.aws.iam import collect_iam
from app.cloud.aws.kms import collect_kms, resolve_key_arn
from app.cloud.aws.organizations import collect_organization
from app.cloud.aws.rds import collect_rds
from app.cloud.aws.reach import bucket_reach
from app.cloud.aws.regions import clean_regions, select_regions
from app.cloud.aws.s3 import KMS_ALGORITHMS, account_public_access_block, collect_buckets
from app.cloud.aws.session import AccountMismatchError, caller_account


def scan(
    session: boto3.Session,
    account_id: str,
    *,
    regions: Iterable[str] | None = None,
    schema_version: int = SCHEMA_VERSION,
) -> dict[str, Any]:
    """Scan the account the session belongs to. `regions` are the account's configured
    regions for regional services (empty or None: the account's enabled regions). Raises
    AccountMismatchError if the session is not in `account_id`, AwsAccessError if it cannot
    even identify itself, and ValueError for a bad region name or schema version; every
    other AWS error is recorded and makes the result partial."""
    if schema_version not in SCANNER_VERSIONS:
        raise ValueError(f"unknown schema_version {schema_version!r}")
    configured = clean_regions(regions or [])
    actual = caller_account(session)
    if actual != account_id:
        raise AccountMismatchError(account_id, actual)

    scanned_at = now_iso()
    rec = Recorder(version=schema_version)
    account_pab = account_public_access_block(session, account_id, rec)
    buckets = collect_buckets(session, rec, schema_version)
    iam = collect_iam(session, rec, schema_version)

    inventory: dict[str, Any] = {
        "schema_version": schema_version,
        "scanner_version": SCANNER_VERSIONS[schema_version],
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
    }
    if schema_version == 1:
        inventory["reach"] = [r.to_dict() for r in bucket_reach(inventory)]
    else:
        scanned_regions = select_regions(session, rec, configured)
        kms = collect_kms(session, scanned_regions, rec)
        for bucket in buckets or []:
            encryption = bucket.get("encryption") or {}
            if encryption.get("algorithm") in KMS_ALGORITHMS:
                bucket["kms_key_arn"] = resolve_key_arn(
                    bucket.get("kms_key_arn"), bucket["region"], account_id, kms.aliases
                )
        inventory.update(
            {
                "regions": scanned_regions,
                "organization": collect_organization(session, account_id, rec),
                "rds_instances": collect_rds(session, scanned_regions, rec),
                "kms_keys": kms.keys,
                "trails": collect_trails(session, scanned_regions, rec),
            }
        )
    inventory["partial"] = rec.partial
    inventory["coverage"] = rec.coverage()
    inventory["errors"] = rec.errors
    return inventory
