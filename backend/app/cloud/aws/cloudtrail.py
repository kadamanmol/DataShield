"""CloudTrail collector: every trail that records events in a scanned region.

DescribeTrails runs in each scanned region with shadow trails included, so a multi-region
trail (or an organization trail) created elsewhere is seen too; trails are kept once, by
ARN. Logging status and event selectors are read from the trail's home region.

`has_management_events` is True when a basic event selector includes management events for
both reads and writes (ReadWriteType "All"), or an advanced selector selects the
Management event category without a readOnly filter. A trail that reports no selectors at
all and no custom selectors uses AWS's default selector (all management events): True.
Values that could not be read are None and the error is kept on the trail.
"""

from __future__ import annotations

from typing import Any

import boto3

from app.cloud.aws.common import BOTO_CONFIG, Recorder, call


def _field(selector: dict[str, Any], name: str) -> dict[str, Any] | None:
    for f in selector.get("FieldSelectors") or []:
        if f.get("Field") == name:
            return f
    return None


def management_events(resp: dict[str, Any], has_custom: bool | None) -> bool:
    basic = resp.get("EventSelectors") or []
    advanced = resp.get("AdvancedEventSelectors") or []
    for sel in basic:
        if sel.get("IncludeManagementEvents", True) and sel.get("ReadWriteType", "All") == "All":
            return True
    for sel in advanced:
        category = _field(sel, "eventCategory")
        if category and "Management" in (category.get("Equals") or []):
            if _field(sel, "readOnly") is None:
                return True
    return not basic and not advanced and has_custom is False


def _trail(session: boto3.Session, rec: Recorder, raw: dict[str, Any]) -> dict[str, Any]:
    arn = raw.get("TrailARN")
    home = raw.get("HomeRegion")
    errors: list[dict[str, str]] = []
    client = session.client("cloudtrail", region_name=home, config=BOTO_CONFIG)
    resp, _, err = call(
        rec, "cloudtrail:GetTrailStatus", client.get_trail_status, resource=arn, Name=arn
    )
    if err:
        errors.append(err)
    is_logging = None if err else bool(resp.get("IsLogging"))
    resp, _, err = call(
        rec,
        "cloudtrail:GetEventSelectors",
        client.get_event_selectors,
        resource=arn,
        TrailName=arn,
    )
    if err:
        errors.append(err)
    has_management = None if err else management_events(resp, raw.get("HasCustomEventSelectors"))
    return {
        "name": raw.get("Name"),
        "arn": arn,
        "home_region": home,
        "is_multi_region": raw.get("IsMultiRegionTrail"),
        "is_organization_trail": raw.get("IsOrganizationTrail"),
        "is_logging": is_logging,
        "log_file_validation": raw.get("LogFileValidationEnabled"),
        "kms_key_arn": raw.get("KmsKeyId") or None,
        "s3_bucket_name": raw.get("S3BucketName"),
        "has_management_events": has_management,
        "errors": errors,
    }


def collect_trails(
    session: boto3.Session, regions: list[str] | None, rec: Recorder
) -> list[dict[str, Any]] | None:
    if regions is None:
        return None
    seen: dict[str, dict[str, Any]] = {}
    failed = 0
    for region in regions:
        client = session.client("cloudtrail", region_name=region, config=BOTO_CONFIG)
        resp, _, err = call(
            rec,
            "cloudtrail:DescribeTrails",
            client.describe_trails,
            resource=f"region/{region}",
            includeShadowTrails=True,
        )
        if err:
            failed += 1
            continue
        for raw in resp.get("trailList", []):
            if raw.get("TrailARN") and raw["TrailARN"] not in seen:
                seen[raw["TrailARN"]] = raw
    if regions and failed == len(regions):
        return None
    return [_trail(session, rec, seen[arn]) for arn in sorted(seen)]
