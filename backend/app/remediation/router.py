"""Fix-it API (wave 3 contract, F1), under /v1/organizations/{org_id}.

  GET /findings/{finding_id}/fix          steps and commands for one finding, and its fix
  PUT /findings/{finding_id}/remediation  create or change the fix (owners, admins, assignee)
  GET /remediations                       the Fix queue, with counts by state
  GET /remediations/{id}/events           the fix's timeline

Any member may read. DataShield never runs a command here: the agent command is run by the
user on their computer, the AWS commands by the user in their account.
"""

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from app.database.session import set_org_context
from app.organizations.dependencies import TenantContext, get_tenant
from app.remediation import service
from app.remediation.schemas import (
    FindingFix,
    RemediationEventOut,
    RemediationList,
    RemediationOut,
    RemediationUpdate,
    State,
)
from app.remediation.states import ChangeError

router = APIRouter(prefix="/organizations/{org_id}", tags=["remediation"])


@router.get("/findings/{finding_id}/fix", response_model=FindingFix)
def get_fix(finding_id: uuid.UUID, ctx: TenantContext = Depends(get_tenant)) -> FindingFix:
    try:
        return service.fix_for_finding(ctx.db, ctx.organization_id, finding_id)
    except service.NotFound:
        raise HTTPException(404, "Finding not found") from None


@router.put("/findings/{finding_id}/remediation", response_model=RemediationOut)
def put_remediation(
    finding_id: uuid.UUID, body: RemediationUpdate, ctx: TenantContext = Depends(get_tenant)
) -> RemediationOut:
    try:
        out = service.update(
            ctx.db,
            ctx.organization_id,
            finding_id,
            body,
            user_id=ctx.user.id,
            role=ctx.role,
            request_id=ctx.request_id,
        )
    except service.NotFound:
        ctx.db.rollback()
        raise HTTPException(404, "Finding not found") from None
    except ChangeError as e:
        ctx.db.rollback()
        raise HTTPException(e.status, e.message) from None
    ctx.db.commit()
    set_org_context(ctx.db, ctx.organization_id)
    return out


@router.get("/remediations", response_model=RemediationList)
def get_remediations(
    state: State | None = Query(default=None),
    assignee: str | None = Query(default=None, description='"me" or a user id'),
    source: Literal["device", "cloud"] | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=service.MAX_LIST),
    ctx: TenantContext = Depends(get_tenant),
) -> RemediationList:
    assignee_id: uuid.UUID | None = None
    if assignee == "me":
        assignee_id = ctx.user.id
    elif assignee:
        try:
            assignee_id = uuid.UUID(assignee)
        except ValueError:
            raise HTTPException(422, 'assignee must be "me" or a user id') from None
    return service.list_remediations(
        ctx.db,
        ctx.organization_id,
        state=state,
        assignee=assignee_id,
        source=source,
        limit=limit,
    )


@router.get("/remediations/{remediation_id}/events", response_model=list[RemediationEventOut])
def get_remediation_events(
    remediation_id: uuid.UUID, ctx: TenantContext = Depends(get_tenant)
) -> list[RemediationEventOut]:
    try:
        return service.list_events(ctx.db, ctx.organization_id, remediation_id)
    except service.NotFound:
        raise HTTPException(404, "Remediation not found") from None
