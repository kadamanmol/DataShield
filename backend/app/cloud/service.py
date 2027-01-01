"""Cloud accounts API logic: accounts, verify, scan jobs and the inventory read model.

Every function takes a session whose tenant context is already set (get_tenant -> RLS) and
also filters by organization id explicitly, like app.exposure.queries.
"""

import uuid
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.cloud import mapping
from app.cloud.aws import templates
from app.cloud.ingest import account_findings_filter
from app.cloud.models import ACTIVE_JOB_STATUSES, CloudAccount, ScanJob
from app.cloud.schemas import (
    BucketOut,
    BucketReach,
    CloudAccountOut,
    CloudAccountSetup,
    CloudFindingOut,
    CloudInventory,
    IdentityOut,
    InventoryCounts,
    ScanJobOut,
    SeverityCounts,
)
from app.config import get_settings
from app.exposure.models import AccessEdge, Accessor, Asset, Finding

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
RECENT_SCANS = 20


# ---------------------------------------------------------------- accounts


def setup_for(account: CloudAccount) -> CloudAccountSetup:
    principal = get_settings().aws_scanner_principal_arn
    return CloudAccountSetup(
        role_name=templates.ROLE_NAME,
        trust_policy=templates.trust_policy(principal, account.external_id),
        permissions_policy=templates.permissions_policy(),
        cloudformation_yaml=templates.cloudformation_yaml(principal, account.external_id),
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


def list_accounts(db: Session, org_id: uuid.UUID) -> list[CloudAccountOut]:
    accounts = list(
        db.execute(
            select(CloudAccount)
            .where(CloudAccount.organization_id == org_id)
            .order_by(CloudAccount.created_at, CloudAccount.id)
        ).scalars()
    )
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


def inventory(
    db: Session, org_id: uuid.UUID, account: CloudAccount, status: str = "open"
) -> CloudInventory:
    """Buckets (not missing), identities (seen since the last complete scan), the findings of
    the account (open by default) and counts. A fixed handful of queries."""
    statuses = {"open": ("open",), "resolved": ("resolved",), "all": ("open", "resolved")}[status]
    source = (mapping.SOURCE_KIND, account.id)

    buckets = list(
        db.execute(
            select(Asset)
            .where(
                Asset.organization_id == org_id,
                Asset.source_kind == source[0],
                Asset.source_id == source[1],
                Asset.asset_type == mapping.BUCKET_ASSET,
                Asset.state != "missing",
            )
            .order_by(Asset.display_path, Asset.id)
        ).scalars()
    )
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
    bucket_ids = {b.id for b in buckets}
    identity_by_id = {i.id: i for i in identities}

    edges = db.execute(
        select(
            AccessEdge.accessor_id,
            AccessEdge.asset_id,
            AccessEdge.can_read,
            AccessEdge.can_write,
            AccessEdge.evidence,
        ).where(
            AccessEdge.organization_id == org_id,
            AccessEdge.evidence_kind == mapping.EDGE_KIND,
            AccessEdge.resolved_at.is_(None),
            AccessEdge.asset_id.in_(list(bucket_ids)),
        )
    ).all()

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

    reach: dict[uuid.UUID, list[BucketReach]] = defaultdict(list)
    reach_count: dict[uuid.UUID, int] = defaultdict(int)
    for accessor_id, asset_id, can_read, can_write, evidence in edges:
        ident = identity_by_id.get(accessor_id)
        if ident is None:
            continue
        reach[asset_id].append(
            BucketReach(
                accessor_id=accessor_id,
                name=ident.name,
                type=ident.accessor_type,
                can_read=can_read,
                can_write=can_write,
                conditional=bool((evidence or {}).get("conditional")),
            )
        )
        reach_count[accessor_id] += 1

    def counts(by_sev: dict[str, int] | None) -> SeverityCounts:
        by_sev = by_sev or {}
        return SeverityCounts(**{k: by_sev.get(k, 0) for k in SEVERITY_RANK})

    def arn_of(attrs: dict[str, Any] | None, key: str) -> str:
        arn = (attrs or {}).get("arn")
        return arn if isinstance(arn, str) and arn else key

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
            buckets=len(bucket_rows), identities=len(identity_rows), findings=counts(open_counts)
        ),
    )
