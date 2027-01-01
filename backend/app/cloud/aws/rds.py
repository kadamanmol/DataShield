"""RDS collector: the DB instances of every scanned region, configuration only (no
connection to a database, no snapshot, no master user name or endpoint is kept).

A region whose list call is refused is recorded as an error with resource "region/<name>"
(the scan becomes partial) and the other regions are still read. The result is None when
every region failed, or when the region list itself is unknown.
"""

from __future__ import annotations

from typing import Any

import boto3

from app.cloud.aws.common import BOTO_CONFIG, Recorder, paginate


def instance(raw: dict[str, Any], region: str) -> dict[str, Any]:
    return {
        "id": raw.get("DBInstanceIdentifier"),
        "arn": raw.get("DBInstanceArn"),
        "region": region,
        "engine": raw.get("Engine"),
        "publicly_accessible": raw.get("PubliclyAccessible"),
        "storage_encrypted": raw.get("StorageEncrypted"),
        "kms_key_arn": raw.get("KmsKeyId") or None,
        "backup_retention_days": raw.get("BackupRetentionPeriod"),
        "deletion_protection": raw.get("DeletionProtection"),
        "iam_auth_enabled": raw.get("IAMDatabaseAuthenticationEnabled"),
        "tags": {t["Key"]: t["Value"] for t in raw.get("TagList") or []},
        "errors": [],
    }


def collect_rds(
    session: boto3.Session, regions: list[str] | None, rec: Recorder
) -> list[dict[str, Any]] | None:
    if regions is None:
        return None
    out: list[dict[str, Any]] = []
    failed = 0
    for region in regions:
        client = session.client("rds", region_name=region, config=BOTO_CONFIG)
        items, err = paginate(
            rec,
            client,
            "describe_db_instances",
            "rds:DescribeDBInstances",
            "DBInstances",
            resource=f"region/{region}",
        )
        if err:
            failed += 1
        out.extend(instance(raw, region) for raw in items)
    if regions and failed == len(regions) and not out:
        return None
    return sorted(out, key=lambda d: (d["region"], d["id"] or ""))
