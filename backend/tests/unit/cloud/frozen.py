"""A frozen schema_version 1 inventory of the synthetic AWS account and its answer sheet
(tests/fixtures/aws_inventory_v1.json, aws_answer_sheet_v1.json).

The live synthetic account (synthetic-environment/aws/) moves to inventory schema 2 in wave 2
(no scanner `reach`, more resources). The backend keeps ingesting v1 inventories unchanged, so
its v1 tests read this copy instead of scanning moto: they keep testing exactly the v1 path
whatever the scanner produces now. Its dates are consistent with its own `scanned_at`, which
is what the rules measure key ages against.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


@cache
def _text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def inventory_v1() -> dict[str, Any]:
    """A fresh copy of the frozen v1 inventory."""
    return json.loads(_text("aws_inventory_v1.json"))


def answer_sheet_v1() -> dict[str, Any]:
    return json.loads(_text("aws_answer_sheet_v1.json"))


ACCOUNT_ID = "123456789012"
PARTNER_ACCOUNT = "210987654321"
PUBLIC_SITE = "arn:aws:s3:::ds-synth-public-site"
PRIVATE_RECORDS = "arn:aws:s3:::ds-synth-private-records"
OPEN_CONFIG = "arn:aws:s3:::ds-synth-open-config"
RECORDS_KEY = f"arn:aws:kms:ap-south-1:{ACCOUNT_ID}:key/00000000-0000-4000-8000-000000000000"
OPEN_KEY = f"arn:aws:kms:ap-south-1:{ACCOUNT_ID}:key/11111111-1111-4111-8111-111111111111"
AWS_KEY = f"arn:aws:kms:ap-south-1:{ACCOUNT_ID}:key/22222222-2222-4222-8222-222222222222"
PUBLIC_DB = f"arn:aws:rds:ap-south-1:{ACCOUNT_ID}:db:ds-synth-public-db"
PRIVATE_DB = f"arn:aws:rds:ap-south-1:{ACCOUNT_ID}:db:ds-synth-private-db"
TRAIL = f"arn:aws:cloudtrail:us-east-1:{ACCOUNT_ID}:trail/ds-synth-main"
BOUNDARY = f"arn:aws:iam::{ACCOUNT_ID}:policy/ds-synth-no-s3"
CONDITION_VALUE = "ds-condition-value-never-stored"  # noqa: S105 - a marker, not a secret


def inventory_v2() -> dict[str, Any]:
    """The frozen v1 inventory turned into schema_version 2 the way the contract describes it
    (docs/product/features/wave-2-contract.md): no scanner reach, bucket policies and KMS key
    ARNs, permissions boundaries, RDS instances, KMS keys and a trail. It carries a condition
    value (CONDITION_VALUE) that must never be stored."""
    inv = inventory_v1()
    inv["schema_version"] = 2
    inv.pop("reach", None)
    inv["regions"] = ["ap-south-1", "us-east-1"]
    inv["organization"] = None
    for b in inv["buckets"]:
        b["policy"] = None
        b["kms_key_arn"] = None
    buckets = {b["arn"]: b for b in inv["buckets"]}
    buckets[PUBLIC_SITE]["policy"] = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": f"{PUBLIC_SITE}/*",
            }
        ],
    }
    buckets[PRIVATE_RECORDS]["kms_key_arn"] = RECORDS_KEY
    buckets[PRIVATE_RECORDS]["policy"] = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{PARTNER_ACCOUNT}:root"},
                "Action": "s3:GetObject",
                "Resource": f"{PRIVATE_RECORDS}/*",
                "Condition": {"StringEquals": {"aws:PrincipalTag/team": CONDITION_VALUE}},
            }
        ],
    }
    # The open-config bucket's policy could not be read: the key is absent.
    del buckets[OPEN_CONFIG]["policy"]
    for ident in inv["users"] + inv["roles"]:
        ident["permissions_boundary_arn"] = None
    auditor = next(r for r in inv["roles"] if r["name"] == "ds-synth-auditor")
    auditor["permissions_boundary_arn"] = BOUNDARY
    inv["policies"][BOUNDARY] = {"name": "ds-synth-no-s3", "aws_managed": False, "document": {}}
    inv["rds_instances"] = [
        {
            "id": "ds-synth-public-db",
            "arn": PUBLIC_DB,
            "region": "ap-south-1",
            "engine": "postgres",
            "publicly_accessible": True,
            "storage_encrypted": False,
            "kms_key_arn": None,
            "backup_retention_days": 0,
            "deletion_protection": False,
            "iam_auth_enabled": False,
            "tags": {"env": "dev"},
            "errors": [],
        },
        {
            "id": "ds-synth-private-db",
            "arn": PRIVATE_DB,
            "region": "ap-south-1",
            "engine": "mysql",
            "publicly_accessible": False,
            "storage_encrypted": True,
            "kms_key_arn": RECORDS_KEY,
            "backup_retention_days": 7,
            "deletion_protection": True,
            "iam_auth_enabled": True,
            "tags": {},
            "errors": [],
        },
    ]
    inv["kms_keys"] = [
        {
            "arn": RECORDS_KEY,
            "id": RECORDS_KEY.rsplit("/", 1)[-1],
            "region": "ap-south-1",
            "manager": "CUSTOMER",
            "state": "Enabled",
            "rotation_enabled": True,
            "aliases": ["alias/records"],
            "policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                        "Action": "kms:*",
                        "Resource": "*",
                    }
                ],
            },
            "errors": [],
        },
        {
            "arn": OPEN_KEY,
            "id": OPEN_KEY.rsplit("/", 1)[-1],
            "region": "ap-south-1",
            "manager": "CUSTOMER",
            "state": "Enabled",
            "rotation_enabled": False,
            "aliases": ["alias/open", "alias/app"],
            "policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Principal": "*", "Action": "kms:Decrypt", "Resource": "*"},
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{PARTNER_ACCOUNT}:root"},
                        "Action": "kms:Encrypt",
                        "Resource": "*",
                        "Condition": {"StringEquals": {"kms:CallerAccount": CONDITION_VALUE}},
                    },
                ],
            },
            "errors": [],
        },
        {
            "arn": AWS_KEY,
            "id": AWS_KEY.rsplit("/", 1)[-1],
            "region": "ap-south-1",
            "manager": "AWS",
            "state": "Enabled",
            "rotation_enabled": None,
            "aliases": ["alias/aws/s3"],
            "policy": None,
            "errors": [],
        },
    ]
    inv["trails"] = [
        {
            "name": "ds-synth-main",
            "arn": TRAIL,
            "home_region": "us-east-1",
            "is_multi_region": False,
            "is_logging": True,
            "log_file_validation": False,
            "kms_key_arn": None,
            "s3_bucket_name": "ds-synth-access-logs",
            "has_management_events": True,
        }
    ]
    return inv
