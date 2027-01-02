"""Cloud accounts API logic: accounts, verify, scan jobs and the inventory read model.

Every function takes a session whose tenant context is already set (get_tenant -> RLS) and
also filters by organization id explicitly, like app.exposure.queries.
"""

import uuid
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException
from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from app.cloud import mapping, mapping_v2, operations
from app.cloud.aws import templates
from app.cloud.ingest import account_findings_filter
from app.cloud.models import ACTIVE_JOB_STATUSES, CloudAccount, ScanJob
from app.cloud.schemas import (
    AccessRowOut,
    BucketOut,
    BucketReach,
    CloudAccountOut,
    CloudAccountSetup,
    CloudFindingOut,
    CloudInventory,
    IdentityOut,
    InventoryCounts,
    ResourceOut,
    ScanJobOut,
    SeverityCounts,
)
from app.common.pagination import Page
from app.config import get_settings
from app.exposure.models import AccessEdge, Accessor, Asset, Finding
from app.remediation.service import states_for

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
RECENT_SCANS = 20
SETUP_POLICY_VERSION = 2  # the setup texts always show the newest role
KIND_ORDER = {"anyone": 0, "external_account": 1, "aws_service": 2, "role": 3, "user": 4}


# ---------------------------------------------------------------- accounts


def _template(fn: Any, *args: Any) -> Any:
    """A templates function for policy v2. Its `version` argument comes with the v2 collectors;
    a templates module without it is called as it is."""
    try:
        return fn(*args, version=SETUP_POLICY_VERSION)
    except TypeError:
        return fn(*args)


def setup_for(account: CloudAccount) -> CloudAccountSetup:
    principal = get_settings().aws_scanner_principal_arn
    return CloudAccountSetup(
        role_name=templates.ROLE_NAME,
        trust_policy=templates.trust_policy(principal, account.external_id),
        permissions_policy=_template(templates.permissions_policy),
        cloudformation_yaml=_template(
            templates.cloudformation_yaml, principal, account.external_id
        ),
    )


def account_out(account: CloudAccount, last_scan: ScanJob | None) -> CloudAccountOut:
    return CloudAccountOut(
        id=account.id,
        provider=account.provider,
        account_id=account.account_id,
        name=account.name,
        role_arn=account.role_arn,
        external_id=account.external_id,
        status=account.status,
        regions=list(account.regions or []),
        last_verified_at=account.last_verified_at,
        last_verify_error=account.last_verify_error,
        coverage=account.coverage,
        created_at=account.created_at,
        last_scan=ScanJobOut.model_validate(last_scan) if last_scan is not None else None,
        setup=setup_for(account),
        scan_schedule=account.scan_schedule,
        next_scan_at=account.next_scan_at,
        policy_version=operations.policy_version(account.coverage),
    )


def get_account(
    db: Session, org_id: uuid.UUID, account_id: uuid.UUID, *, lock: bool = False
) -> CloudAccount:
    stmt = select(CloudAccount).where(
        CloudAccount.id == account_id, CloudAccount.organization_id == org_id
    )
    if lock:
        # Locked reads decide what to change: never trust attributes loaded earlier.
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    account = db.execute(stmt).scalar_one_or_none()
    if account is None:
        raise HTTPException(404, "Cloud account not found")
    return account


def latest_scans(
    db: Session, org_id: uuid.UUID, account_ids: list[uuid.UUID]
) -> dict[uuid.UUID, ScanJob]:
    if not account_ids:
        return {}
    rows = db.execute(
        select(ScanJob)
        .where(ScanJob.organization_id == org_id, ScanJob.cloud_account_id.in_(account_ids))
        .order_by(ScanJob.cloud_account_id, ScanJob.created_at.desc(), ScanJob.id.desc())
        .distinct(ScanJob.cloud_account_id)
    ).scalars()
    return {j.cloud_account_id: j for j in rows}


def list_accounts(db: Session, org_id: uuid.UUID, page: Page) -> list[CloudAccountOut]:
    rows = page.by_time(
        db,
        f"cloud-accounts:{org_id}",
        select(CloudAccount).where(CloudAccount.organization_id == org_id),
        (CloudAccount.created_at, CloudAccount.id),
        lambda r: (r.CloudAccount.created_at, r.CloudAccount.id),
    )
    accounts = [r.CloudAccount for r in rows]
    scans = latest_scans(db, org_id, [a.id for a in accounts])
    return [account_out(a, scans.get(a.id)) for a in accounts]


def one_account(db: Session, org_id: uuid.UUID, account: CloudAccount) -> CloudAccountOut:
    return account_out(account, latest_scans(db, org_id, [account.id]).get(account.id))


def touch(account: CloudAccount) -> None:
    account.updated_at = datetime.now(UTC)


# ---------------------------------------------------------------- scans


def active_scan(db: Session, org_id: uuid.UUID, account_id: uuid.UUID) -> ScanJob | None:
    return db.execute(
        select(ScanJob)
        .where(
            ScanJob.organization_id == org_id,
            ScanJob.cloud_account_id == account_id,
            ScanJob.status.in_(ACTIVE_JOB_STATUSES),
        )
        .limit(1)
    ).scalar_one_or_none()


def list_scans(db: Session, org_id: uuid.UUID, account_id: uuid.UUID) -> list[ScanJob]:
    return list(
        db.execute(
            select(ScanJob)
            .where(ScanJob.organization_id == org_id, ScanJob.cloud_account_id == account_id)
            .order_by(ScanJob.created_at.desc(), ScanJob.id.desc())
            .limit(RECENT_SCANS)
        ).scalars()
    )


def get_scan(db: Session, org_id: uuid.UUID, scan_id: uuid.UUID) -> ScanJob:
    job = db.execute(
        select(ScanJob).where(ScanJob.id == scan_id, ScanJob.organization_id == org_id)
    ).scalar_one_or_none()
    if job is None:
        raise HTTPException(404, "Scan not found")
    return job


# ---------------------------------------------------------------- inventory


def _severity(raw: str) -> str:
    return "high" if raw == "critical" else raw


def _latest_complete_start(
    db: Session, org_id: uuid.UUID, account_id: uuid.UUID
) -> datetime | None:
    return db.execute(
        select(func.max(ScanJob.started_at)).where(
            ScanJob.organization_id == org_id,
            ScanJob.cloud_account_id == account_id,
            ScanJob.status == "succeeded",
        )
    ).scalar_one_or_none()


def _open_edges(
    db: Session, org_id: uuid.UUID, asset_ids: list[uuid.UUID]
) -> dict[uuid.UUID, list[mapping_v2.StoredEdge]]:
    """Open access edges (v1 and effective) on the given assets with their accessors, one
    per accessor and asset (the effective edge wins), by asset."""
    if not asset_ids:
        return {}
    rows = db.execute(
        select(
            AccessEdge.asset_id,
            AccessEdge.accessor_id,
            Accessor.name,
            Accessor.accessor_type,
            Accessor.attributes,
            AccessEdge.can_read,
            AccessEdge.can_write,
            AccessEdge.evidence_kind,
            AccessEdge.evidence,
            AccessEdge.confidence,
        )
        .join(
            Accessor,
            and_(
                Accessor.organization_id == AccessEdge.organization_id,
                Accessor.id == AccessEdge.accessor_id,
            ),
        )
        .where(
            AccessEdge.organization_id == org_id,
            AccessEdge.evidence_kind.in_(mapping_v2.EDGE_KINDS),
            AccessEdge.resolved_at.is_(None),
            AccessEdge.asset_id.in_(asset_ids),
        )
    ).all()
    by_asset: dict[uuid.UUID, list[mapping_v2.StoredEdge]] = defaultdict(list)
    for asset_id, accessor_id, name, a_type, attrs, read, write, kind, evidence, conf in rows:
        arn = (attrs or {}).get("arn")
        by_asset[asset_id].append(
            mapping_v2.StoredEdge(
                accessor_id=accessor_id,
                name=name,
                accessor_type=a_type,
                accessor_arn=arn if isinstance(arn, str) else None,
                can_read=read,
                can_write=write,
                evidence_kind=kind,
                evidence=evidence,
                confidence=conf,
            )
        )
    return {a: mapping_v2.prefer_effective(edges) for a, edges in by_asset.items()}


def inventory(
    db: Session, org_id: uuid.UUID, account: CloudAccount, status: str = "open"
) -> CloudInventory:
    """Buckets, databases, keys and trails (not missing), identities (seen since the last
    complete scan), the findings of the account (open by default) and counts. A fixed handful
    of queries."""
    statuses = {"open": ("open",), "resolved": ("resolved",), "all": ("open", "resolved")}[status]
    source = (mapping.SOURCE_KIND, account.id)

    assets = list(
        db.execute(
            select(Asset)
            .where(
                Asset.organization_id == org_id,
                Asset.source_kind == source[0],
                Asset.source_id == source[1],
                Asset.asset_type.in_((mapping.BUCKET_ASSET, *mapping_v2.RESOURCE_ASSETS)),
                Asset.state != "missing",
            )
            .order_by(Asset.display_path, Asset.id)
        ).scalars()
    )
    buckets = [a for a in assets if a.asset_type == mapping.BUCKET_ASSET]
    identity_stmt = select(Accessor).where(
        Accessor.organization_id == org_id,
        Accessor.source_kind == source[0],
        Accessor.source_id == source[1],
        Accessor.accessor_type.in_((mapping.USER_ACCESSOR, mapping.ROLE_ACCESSOR)),
    )
    cutoff = _latest_complete_start(db, org_id, account.id)
    if cutoff is not None:
        identity_stmt = identity_stmt.where(Accessor.last_seen_at >= cutoff)
    identities = list(
        db.execute(identity_stmt.order_by(Accessor.accessor_type, Accessor.name, Accessor.id))
        .scalars()
        .all()
    )
    identity_ids = {i.id for i in identities}
    edges = _open_edges(db, org_id, [b.id for b in buckets])

    # Open findings are always read: every count is of open findings, whatever the filter.
    stored = list(
        db.execute(
            select(Finding)
            .where(
                *account_findings_filter(org_id, account.id),
                Finding.status.in_(set(statuses) | {"open"}),
            )
            .order_by(Finding.rule_id, Finding.id)
        ).scalars()
    )
    findings = [f for f in stored if f.status in statuses]

    open_by_asset: dict[uuid.UUID, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    open_by_accessor: dict[uuid.UUID, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    open_counts: dict[str, int] = defaultdict(int)
    for f in stored:
        if f.status != "open":
            continue
        open_counts[_severity(f.severity)] += 1
        if f.asset_id is not None:
            open_by_asset[f.asset_id][_severity(f.severity)] += 1
        if f.accessor_id is not None:
            open_by_accessor[f.accessor_id][_severity(f.severity)] += 1

    def arn_of(attrs: dict[str, Any] | None, key: str) -> str:
        arn = (attrs or {}).get("arn")
        return arn if isinstance(arn, str) and arn else key

    reach: dict[uuid.UUID, list[BucketReach]] = defaultdict(list)
    reach_count: dict[uuid.UUID, int] = defaultdict(int)
    for b in buckets:
        for edge in edges.get(b.id, []):
            identity = edge.accessor_type in (mapping.USER_ACCESSOR, mapping.ROLE_ACCESSOR)
            if identity and edge.accessor_id not in identity_ids:
                continue  # an identity not seen since the last complete scan
            row = mapping_v2.reach_out(edge, arn_of(b.attributes, b.external_key))
            reach[b.id].append(
                BucketReach(
                    accessor_id=edge.accessor_id,
                    name=edge.name,
                    type=edge.accessor_type,
                    can_read=edge.can_read,
                    can_write=edge.can_write,
                    conditional=row["decision"] != "allowed",
                    principal_kind=row["principal_kind"],
                    principal_arn=row["principal_arn"],
                    via=row["via"],
                    decision=row["decision"],
                    confidence=row["confidence"],
                    limits=row["limits"],
                )
            )
            reach_count[edge.accessor_id] += 1

    def counts(by_sev: dict[str, int] | None) -> SeverityCounts:
        by_sev = by_sev or {}
        return SeverityCounts(**{k: by_sev.get(k, 0) for k in SEVERITY_RANK})

    bucket_rows = [
        BucketOut(
            id=b.id,
            name=b.display_path or b.external_key,
            arn=arn_of(b.attributes, b.external_key),
            region=(b.attributes or {}).get("region"),
            attributes=b.attributes,
            open_findings=counts(open_by_asset.get(b.id)),
            reachable_by=sorted(reach.get(b.id, []), key=lambda r: (r.type, r.name)),
        )
        for b in buckets
    ]

    def resources(asset_type: str) -> list[ResourceOut]:
        return [
            ResourceOut(
                id=a.id,
                name=a.display_path or a.external_key,
                arn=arn_of(a.attributes, a.external_key),
                region=(a.attributes or {}).get("region"),
                attributes=a.attributes,
                open_findings=counts(open_by_asset.get(a.id)),
            )
            for a in assets
            if a.asset_type == asset_type
        ]

    databases = resources(mapping_v2.RDS_ASSET)
    keys = resources(mapping_v2.KMS_ASSET)
    trails = resources(mapping_v2.TRAIL_ASSET)
    identity_rows = [
        IdentityOut(
            id=i.id,
            name=i.name,
            arn=arn_of(i.attributes, i.external_key),
            type=i.accessor_type,
            attributes=i.attributes,
            open_findings=counts(open_by_accessor.get(i.id)),
            can_reach_buckets=reach_count.get(i.id, 0),
        )
        for i in identities
    ]
    fixes = states_for(db, org_id, [f.id for f in findings])
    finding_rows = sorted(
        (
            CloudFindingOut(
                id=f.id,
                rule_id=f.rule_id,
                title=str((f.details or {}).get("title") or f.rule_id),
                severity=_severity(f.severity),
                status=f.status,
                subject_arn=str((f.details or {}).get("subject_arn") or ""),
                details=f.details,
                fix=str((f.details or {}).get("fix") or ""),
                first_seen_at=f.first_seen_at,
                last_seen_at=f.last_seen_at,
                remediation_state=fixes.get(f.id),
            )
            for f in findings
        ),
        key=lambda f: (
            f.status != "open",
            SEVERITY_RANK.get(f.severity, 3),
            f.rule_id,
            f.subject_arn,
            str(f.id),
        ),
    )
    return CloudInventory(
        buckets=bucket_rows,
        identities=identity_rows,
        findings=finding_rows,
        counts=InventoryCounts(
            buckets=len(bucket_rows),
            identities=len(identity_rows),
            findings=counts(open_counts),
            databases=len(databases),
            keys=len(keys),
            trails=len(trails),
        ),
        databases=databases,
        keys=keys,
        trails=trails,
    )


# ---------------------------------------------------------------- effective access


def bucket_access(
    db: Session, org_id: uuid.UUID, account: CloudAccount, bucket_arn: str
) -> list[AccessRowOut]:
    """Who can reach one bucket of the account, as reach rows: anyone first, then other
    accounts, services, roles and users. 404 when the account has no such bucket."""
    bucket = db.execute(
        select(Asset).where(
            Asset.organization_id == org_id,
            Asset.source_kind == mapping.SOURCE_KIND,
            Asset.source_id == account.id,
            Asset.asset_type == mapping.BUCKET_ASSET,
            Asset.external_key == mapping.external_key(bucket_arn),
        )
    ).scalar_one_or_none()
    if bucket is None:
        raise HTTPException(404, "Bucket not found")
    arn = (bucket.attributes or {}).get("arn")
    arn = arn if isinstance(arn, str) and arn else bucket_arn
    rows = [
        AccessRowOut(**mapping_v2.reach_out(edge, arn))
        for edge in _open_edges(db, org_id, [bucket.id]).get(bucket.id, [])
    ]
    return sorted(
        rows, key=lambda r: (KIND_ORDER.get(r.principal_kind, 9), r.name, str(r.accessor_id))
    )


# ---------------------------------------------------------------- schedules


def set_schedule(account: CloudAccount, schedule: str, now: datetime) -> bool:
    """Set the account's scan schedule; a schedule that is set (again) starts its interval
    now. Returns whether anything changed."""
    if schedule == account.scan_schedule and (
        schedule == "off" or account.next_scan_at is not None
    ):
        return False
    account.scan_schedule = schedule
    account.next_scan_at = operations.first_scan_at(schedule, now)
    return True


def plan_first_scheduled_scan(account: CloudAccount, now: datetime) -> None:
    """A verified account with a schedule and nothing planned gets its first scheduled scan
    one interval from now."""
    if account.status == "verified" and account.next_scan_at is None:
        account.next_scan_at = operations.first_scan_at(account.scan_schedule, now)
