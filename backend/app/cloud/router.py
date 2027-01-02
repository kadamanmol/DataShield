"""Cloud accounts API (docs/product/features/aws-scanner-v1.md, "API").

All under /v1/organizations/{org_id}. Owners and admins create, change, verify, disable and
scan; every member role may read. The tenant comes from the membership (get_tenant) and RLS.
Every change writes an audit entry; audit details never hold the external ID or credentials.
"""

import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.audit import service as audit
from app.cloud import mapping, service
from app.cloud.connect import SessionFactory, default_session_factory, verify_account
from app.cloud.models import CloudAccount, ScanJob
from app.cloud.schemas import (
    AccessRowOut,
    CloudAccountCreate,
    CloudAccountOut,
    CloudAccountUpdate,
    CloudInventory,
    ScanJobOut,
)
from app.common.pagination import Page
from app.config import get_settings
from app.database.session import set_org_context
from app.organizations.dependencies import TenantContext, get_tenant, require_role
from app.organizations.roles import Role

router = APIRouter(prefix="/organizations/{org_id}", tags=["cloud"])


def get_session_factory() -> SessionFactory:
    """How verify gets an AWS session. Tests override this dependency with a fake."""
    return default_session_factory


def _audit(ctx: TenantContext, action: str, target_type: str, target_id, details=None) -> None:
    audit.record(
        ctx.db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        action=action,
        target_type=target_type,
        target_id=str(target_id),
        details=details or {},
        request_id=ctx.request_id,
    )


def _commit(ctx: TenantContext) -> None:
    """Commit, then restore the tenant context (it is transaction-local) for the reads that
    build the response."""
    ctx.db.commit()
    set_org_context(ctx.db, ctx.organization_id)


# ---------------------------------------------------------------- accounts


@router.post("/cloud-accounts", response_model=CloudAccountOut, status_code=status.HTTP_201_CREATED)
def create_cloud_account(
    body: CloudAccountCreate, ctx: TenantContext = Depends(require_role(Role.ADMIN))
) -> CloudAccountOut:
    existing = ctx.db.execute(
        select(CloudAccount.id).where(
            CloudAccount.organization_id == ctx.organization_id,
            CloudAccount.provider == body.provider,
            CloudAccount.account_id == body.account_id,
        )
    ).first()
    if existing is not None:
        raise HTTPException(409, "This AWS account is already connected")
    account = CloudAccount(
        organization_id=ctx.organization_id,
        provider=body.provider,
        account_id=body.account_id,
        name=body.name,
        external_id=mapping.new_external_id(),
        regions=[],
        status="pending",
        created_by=ctx.user.id,
    )
    ctx.db.add(account)
    try:
        ctx.db.flush()
    except IntegrityError:
        ctx.db.rollback()
        raise HTTPException(409, "This AWS account is already connected") from None
    _audit(
        ctx,
        "cloud_account.created",
        "cloud_account",
        account.id,
        {"provider": body.provider, "account_id": body.account_id},
    )
    _commit(ctx)
    return service.one_account(ctx.db, ctx.organization_id, account)


@router.get("/cloud-accounts", response_model=list[CloudAccountOut])
def list_cloud_accounts(
    page: Page = Depends(), ctx: TenantContext = Depends(get_tenant)
) -> list[CloudAccountOut]:
    """First connected first, one page at a time (app.common.pagination)."""
    return service.list_accounts(ctx.db, ctx.organization_id, page)


@router.get("/cloud-accounts/{account_id}", response_model=CloudAccountOut)
def get_cloud_account(
    account_id: uuid.UUID, ctx: TenantContext = Depends(get_tenant)
) -> CloudAccountOut:
    account = service.get_account(ctx.db, ctx.organization_id, account_id)
    return service.one_account(ctx.db, ctx.organization_id, account)


@router.patch("/cloud-accounts/{account_id}", response_model=CloudAccountOut)
def update_cloud_account(
    account_id: uuid.UUID,
    body: CloudAccountUpdate,
    ctx: TenantContext = Depends(require_role(Role.ADMIN)),
) -> CloudAccountOut:
    account = service.get_account(ctx.db, ctx.organization_id, account_id, lock=True)
    changed: list[str] = []
    if body.role_arn is not None:
        try:
            role_arn = mapping.validate_role_arn(body.role_arn, account.account_id)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        if role_arn != account.role_arn:
            account.role_arn = role_arn
            changed.append("role_arn")
            if account.status != "disabled":
                # A new role has not been verified yet.
                account.status = "pending"
                account.last_verify_error = None
    if body.name is not None and body.name != account.name:
        account.name = body.name
        changed.append("name")
    if body.regions is not None and body.regions != list(account.regions or []):
        account.regions = body.regions
        changed.append("regions")
    if body.scan_schedule is not None and service.set_schedule(
        account, body.scan_schedule, datetime.now(UTC)
    ):
        changed.append("scan_schedule")
    if changed:
        service.touch(account)
        _audit(ctx, "cloud_account.updated", "cloud_account", account.id, {"fields": changed})
        _commit(ctx)
    return service.one_account(ctx.db, ctx.organization_id, account)


@router.post("/cloud-accounts/{account_id}/verify", response_model=CloudAccountOut)
def verify_cloud_account(
    account_id: uuid.UUID,
    ctx: TenantContext = Depends(require_role(Role.ADMIN)),
    session_factory: SessionFactory = Depends(get_session_factory),
) -> CloudAccountOut:
    account = service.get_account(ctx.db, ctx.organization_id, account_id)
    if account.status == "disabled":
        raise HTTPException(409, "This cloud account is disabled")
    if not account.role_arn:
        raise HTTPException(409, "Paste the role ARN before verifying")
    role_arn, external_id, aws_account = account.role_arn, account.external_id, account.account_id
    # No transaction is held open while AWS answers (the timeout bounds the wait).
    ctx.db.commit()  # nothing was changed; this only ends the transaction
    outcome = verify_account(
        session_factory,
        role_arn,
        external_id,
        aws_account,
        timeout=get_settings().aws_verify_timeout_seconds,
    )

    set_org_context(ctx.db, ctx.organization_id)  # the commit ended the transaction-local context
    account = service.get_account(ctx.db, ctx.organization_id, account_id, lock=True)
    if account.status == "disabled" or account.role_arn != role_arn:
        raise HTTPException(409, "The account changed while it was being verified")
    account.status = outcome.status
    account.last_verified_at = datetime.now(UTC)
    account.last_verify_error = outcome.error
    if outcome.coverage is not None:
        account.coverage = outcome.coverage
    service.plan_first_scheduled_scan(account, account.last_verified_at)
    service.touch(account)
    _audit(
        ctx,
        "cloud_account.verified",
        "cloud_account",
        account.id,
        {
            "status": outcome.status,
            "error": outcome.error,
            "missing_permissions": len(outcome.missing_permissions),
        },
    )
    _commit(ctx)
    return service.one_account(ctx.db, ctx.organization_id, account)


@router.delete("/cloud-accounts/{account_id}", response_model=CloudAccountOut)
def disable_cloud_account(
    account_id: uuid.UUID, ctx: TenantContext = Depends(require_role(Role.ADMIN))
) -> CloudAccountOut:
    """Disables the account (status 'disabled'); its data is kept."""
    account = service.get_account(ctx.db, ctx.organization_id, account_id, lock=True)
    if account.status != "disabled":
        account.status = "disabled"
        service.touch(account)
        _audit(ctx, "cloud_account.disabled", "cloud_account", account.id)
        _commit(ctx)
    return service.one_account(ctx.db, ctx.organization_id, account)


# ---------------------------------------------------------------- scans


@router.post(
    "/cloud-accounts/{account_id}/scans",
    response_model=ScanJobOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def request_scan(
    account_id: uuid.UUID, ctx: TenantContext = Depends(require_role(Role.ADMIN))
) -> ScanJob:
    # The row lock on the account serialises scan requests for it: at most one active job.
    account = service.get_account(ctx.db, ctx.organization_id, account_id, lock=True)
    if account.status == "disabled":
        raise HTTPException(409, "This cloud account is disabled")
    if not account.role_arn:
        raise HTTPException(409, "Paste the role ARN and verify before scanning")
    if service.active_scan(ctx.db, ctx.organization_id, account.id) is not None:
        raise HTTPException(409, "A scan of this account is already queued or running")
    job = ScanJob(
        organization_id=ctx.organization_id,
        cloud_account_id=account.id,
        scan_type="aws_inventory",
        status="queued",
        trigger="manual",
        requested_by=ctx.user.id,
        progress={"stage": "queued", "message": "Waiting for the scanner"},
    )
    ctx.db.add(job)
    ctx.db.flush()
    _audit(
        ctx,
        "cloud_scan.requested",
        "scan_job",
        job.id,
        {"cloud_account_id": str(account.id), "trigger": "manual"},
    )
    _commit(ctx)
    ctx.db.refresh(job)
    return job


@router.get("/cloud-accounts/{account_id}/scans", response_model=list[ScanJobOut])
def list_account_scans(
    account_id: uuid.UUID, ctx: TenantContext = Depends(get_tenant)
) -> list[ScanJob]:
    account = service.get_account(ctx.db, ctx.organization_id, account_id)
    return service.list_scans(ctx.db, ctx.organization_id, account.id)


@router.get("/scans/{scan_id}", response_model=ScanJobOut)
def get_scan_job(scan_id: uuid.UUID, ctx: TenantContext = Depends(get_tenant)) -> ScanJob:
    return service.get_scan(ctx.db, ctx.organization_id, scan_id)


# ---------------------------------------------------------------- inventory


@router.get("/cloud-accounts/{account_id}/inventory", response_model=CloudInventory)
def get_inventory(
    account_id: uuid.UUID,
    status: Literal["open", "resolved", "all"] = Query(default="open"),
    ctx: TenantContext = Depends(get_tenant),
) -> CloudInventory:
    """Buckets, identities and findings of one account for the Cloud page. status filters
    findings only."""
    account = service.get_account(ctx.db, ctx.organization_id, account_id)
    return service.inventory(ctx.db, ctx.organization_id, account, status)


@router.get("/cloud-accounts/{account_id}/access", response_model=list[AccessRowOut])
def get_bucket_access(
    account_id: uuid.UUID,
    bucket_arn: str = Query(min_length=13, max_length=2048),
    ctx: TenantContext = Depends(get_tenant),
) -> list[AccessRowOut]:
    """Who can reach one bucket of the account (effective access rows; v1 scans read as
    attached-policy rows)."""
    account = service.get_account(ctx.db, ctx.organization_id, account_id)
    return service.bucket_access(ctx.db, ctx.organization_id, account, bucket_arn)
