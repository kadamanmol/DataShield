"""The local MCP proxy's events (wave 2 contract, track 3).

POST /v1/devices/mcp-events: a device uploads what its MCP proxy saw. Same order and limits as
the findings upload: body size cap (413, before anything is parsed) -> device token (401,
tenant from the credential only, each token used once) -> per-device rate limit (429) -> strict
parse (422, nothing echoed back) -> one transaction. 200 with {"accepted": n}; a resent event
id is ignored.

GET /v1/organizations/{org}/devices/{device_id}/mcp-activity and
GET /v1/organizations/{org}/mcp-activity: read-only, any member role.
"""

import logging
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError

from app.audit import service as audit
from app.devices import ratelimit
from app.devices.dependencies import DeviceContext, get_device
from app.devices.findings_router import read_limited_body
from app.devices.mcp_activity import device_mcp_activity, list_mcp_activity
from app.devices.mcp_events_schemas import (
    DeviceMcpActivity,
    DeviceMcpActivityRow,
    McpEventsUpload,
    McpEventsUploadResponse,
)
from app.devices.mcp_events_service import McpIngestResult, ingest
from app.organizations.dependencies import TenantContext, get_tenant

log = logging.getLogger("datashield.devices")

agent_router = APIRouter(prefix="/devices", tags=["device agent"])
org_router = APIRouter(prefix="/organizations/{org_id}", tags=["mcp activity"])

MCP_EVENTS_UPLOADS_PER_MINUTE = 30


@agent_router.post("/mcp-events", response_model=McpEventsUploadResponse)
def upload_mcp_events(
    request: Request,
    raw: bytes = Depends(read_limited_body),
    ctx: DeviceContext = Depends(get_device),
) -> McpEventsUploadResponse:
    ratelimit.enforce(request, f"device-mcp-events:{ctx.device.id}", MCP_EVENTS_UPLOADS_PER_MINUTE)
    try:
        body = McpEventsUpload.model_validate_json(raw)
    except ValidationError as e:
        # Never echo input back: a field may hold, by mistake, text from a tool call.
        errors = [
            {"loc": ("body", *err["loc"]), "msg": err["msg"], "type": err["type"]}
            for err in e.errors(include_input=False, include_url=False, include_context=False)
        ]
        raise RequestValidationError(errors) from None

    result = ingest(ctx.db, ctx.device, ctx.organization_id, body)
    # The agent also uploads after every scan, often with nothing new: audit only changes.
    if result.accepted or result.risks.resolved_risks:
        _audit(request, ctx, result)
    ctx.device.last_seen_at = datetime.now(UTC)
    ctx.db.commit()
    log.info(
        "device mcp events upload device=%s received=%d accepted=%d",
        ctx.device.id,
        result.received,
        result.accepted,
    )
    return McpEventsUploadResponse(accepted=result.accepted)


def _audit(request: Request, ctx: DeviceContext, result: McpIngestResult) -> None:
    audit.record(
        ctx.db,
        organization_id=ctx.organization_id,
        actor_user_id=None,
        action="device.mcp_events_uploaded",
        target_type="device",
        target_id=str(ctx.device.id),
        # Counts only: no server names, MCP tool names or rule hits in the audit trail.
        details={
            "received": result.received,
            "accepted": result.accepted,
            "unknown_servers": result.unknown_servers,
            "wrapped_servers": result.wrapped_servers,
            "risks": result.risks.risks,
            "resolved_risks": result.risks.resolved_risks,
            "risks_by_rule": dict(sorted(result.risks.by_rule.items())),
        },
        request_id=getattr(request.state, "request_id", None),
    )


@org_router.get("/devices/{device_id}/mcp-activity", response_model=DeviceMcpActivity)
def get_device_mcp_activity(
    device_id: uuid.UUID, ctx: TenantContext = Depends(get_tenant)
) -> DeviceMcpActivity:
    """One device: its MCP servers, which are wrapped by the DataShield proxy, events per
    server in the last 7 days and the 50 most recent events (never any values)."""
    result = device_mcp_activity(ctx.db, ctx.organization_id, device_id)
    if result is None:
        raise HTTPException(404, "Device not found")
    return result


@org_router.get("/mcp-activity", response_model=list[DeviceMcpActivityRow])
def get_mcp_activity(ctx: TenantContext = Depends(get_tenant)) -> list[DeviceMcpActivityRow]:
    """Every device of the organization with its wrapped servers and event counts."""
    return list_mcp_activity(ctx.db, ctx.organization_id)
