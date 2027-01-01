"""Which regions a scan reads for regional services (RDS, KMS, CloudTrail).

The account's configured regions (`cloud_accounts.regions`) when it has any; otherwise the
regions enabled for the account, from `ec2:DescribeRegions` (regions that need no opt-in
plus the ones the account opted in to). When neither is available the list is None: the
regional collectors then report None (unknown), never a guess.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

import boto3

from app.cloud.aws.common import BOTO_CONFIG, Recorder, call

REGION_NAME = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-\d{1,2}$")
ENABLED = frozenset({"opt-in-not-required", "opted-in"})
DESCRIBE_FROM = "us-east-1"


def clean_regions(regions: Iterable[str]) -> list[str]:
    """Sorted, de-duplicated region names. Raises ValueError for a name that is not one."""
    out = set()
    for region in regions:
        if not isinstance(region, str) or not REGION_NAME.match(region):
            raise ValueError(f"not an AWS region name: {region!r}")
        out.add(region)
    return sorted(out)


def enabled_regions(session: boto3.Session, rec: Recorder) -> list[str] | None:
    client = session.client("ec2", region_name=DESCRIBE_FROM, config=BOTO_CONFIG)
    resp, _, err = call(
        rec, "ec2:DescribeRegions", client.describe_regions, resource="account", AllRegions=False
    )
    if err:
        return None
    names = [
        r["RegionName"]
        for r in resp.get("Regions", [])
        if r.get("OptInStatus", "opt-in-not-required") in ENABLED
        and REGION_NAME.match(r.get("RegionName", ""))
    ]
    return sorted(set(names))


def select_regions(
    session: boto3.Session, rec: Recorder, configured: Iterable[str] | None = None
) -> list[str] | None:
    """The configured regions, else the account's enabled regions (None if unreadable)."""
    chosen = clean_regions(configured or [])
    if chosen:
        return chosen
    return enabled_regions(session, rec)
