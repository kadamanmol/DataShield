"""Organization-wide read API for the dashboard's Overview, AI access and Findings pages.
Read-only; any member role (viewer and up). The tenant comes from the membership and RLS."""

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Path, Query

from app.common.pagination import Page
from app.organizations.dependencies import TenantContext, get_tenant
from app.overview import queries
from app.overview.schemas import OrgFinding, Overview, ToolReach

router = APIRouter(prefix="/organizations/{org_id}", tags=["overview"])


@router.get("/overview", response_model=Overview)
def get_overview(ctx: TenantContext = Depends(get_tenant)) -> Overview:
    """Totals over every device and cloud account, the AI tools in use, and what to fix first."""
    return queries.overview(ctx.db, ctx.organization_id)


@router.get("/findings", response_model=list[OrgFinding])
def list_findings(
    page: Page = Depends(),
    kind: queries.Kind = Query(default="risk"),
    status: queries.Status = Query(default="open"),
    severity: Literal["high", "medium", "low"] | None = Query(default=None),
    device_id: uuid.UUID | None = Query(default=None),
    ctx: TenantContext = Depends(get_tenant),
) -> list[OrgFinding]:
    """AI risks, secrets or cloud findings of the whole organization, the worst first, then the
    newest, one page at a time (app.common.pagination)."""
    return queries.list_findings(
        ctx.db,
        ctx.organization_id,
        page,
        kind=kind,
        status=status,
        severity=severity,
        device_id=device_id,
    )


@router.get("/ai-tools/{tool_id}/reach", response_model=ToolReach)
def get_tool_reach(
    tool_id: str = Path(max_length=100),
    only_risks: bool = Query(default=False),
    limit: int = Query(default=10, ge=1, le=50),
    offset: int = Query(default=0, ge=0, le=100_000),
    ctx: TenantContext = Depends(get_tenant),
) -> ToolReach:
    """The folders one AI tool reaches on every device, those with the worst findings first."""
    return queries.tool_reach(
        ctx.db, ctx.organization_id, tool_id, only_risks=only_risks, limit=limit, offset=offset
    )
