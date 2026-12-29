"""POST /v1/devices/findings: a device uploads what its AI tools can reach and what secrets it
found there (contract: docs/contracts/device-findings-v1.md).

Order: body size cap (413, before anything is parsed) -> device token (401, tenant from the
credential only) -> per-device rate limit (429) -> strict parse (422) -> one transaction.
"""

import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError

from app.audit import service as audit
from app.devices import ratelimit
from app.devices.dependencies import DeviceContext, get_device
from app.devices.findings_schemas import MAX_BODY_BYTES, FindingsUpload, FindingsUploadResponse
from app.devices.findings_service import ingest
from app.rules.ai_device import RiskCounts

log = logging.getLogger("datashield.devices")

router = APIRouter(prefix="/devices", tags=["device agent"])

FINDINGS_UPLOADS_PER_MINUTE = 30


def _too_large() -> HTTPException:
    return HTTPException(413, f"Request body larger than {MAX_BODY_BYTES} bytes")


async def read_limited_body(request: Request) -> bytes:
    """Read the raw body, refusing more than MAX_BODY_BYTES without buffering it all."""
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > MAX_BODY_BYTES:
                raise _too_large()
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length") from None
    parts: list[bytes] = []
    size = 0
    async for part in request.stream():
        size += len(part)
        if size > MAX_BODY_BYTES:
            raise _too_large()
        parts.append(part)
    return b"".join(parts)


def _risk_counts(risks: RiskCounts | None) -> dict:
    """Risk counts for the audit trail: numbers per rule only, never paths or tools."""
    if risks is None:
        return {}
    return {
        "risks": risks.risks,
        "resolved_risks": risks.resolved_risks,
        "risks_by_rule": dict(sorted(risks.by_rule.items())),
    }


@router.post("/findings", response_model=FindingsUploadResponse)
def upload_findings(
    request: Request,
    raw: bytes = Depends(read_limited_body),
    ctx: DeviceContext = Depends(get_device),
) -> FindingsUploadResponse:
    ratelimit.enforce(request, f"device-findings:{ctx.device.id}", FINDINGS_UPLOADS_PER_MINUTE)
    try:
        body = FindingsUpload.model_validate_json(raw)
    except ValidationError as e:
        # Never echo input back: it may hold paths or, by mistake, secret-like strings.
        errors = [
            {"loc": ("body", *err["loc"]), "msg": err["msg"], "type": err["type"]}
            for err in e.errors(include_input=False, include_url=False, include_context=False)
        ]
        raise RequestValidationError(errors) from None

    result = ingest(ctx.db, ctx.device, ctx.organization_id, body)
    if result.status == "accepted":
        audit.record(
            ctx.db,
            organization_id=ctx.organization_id,
            actor_user_id=None,
            action="device.findings_uploaded",
            target_type="device",
            target_id=str(ctx.device.id),
            # Counts only: no paths, rule hits or fingerprints in the audit trail.
            details={
                "batch_id": str(body.batch_id),
                "complete": body.complete,
                **result.counts.model_dump(),
                **_risk_counts(result.risks),
            },
            request_id=getattr(request.state, "request_id", None),
        )
        ctx.device.last_seen_at = datetime.now(UTC)
        ctx.db.commit()
    log.info(
        "device findings upload device=%s status=%s findings=%d",
        ctx.device.id,
        result.status,
        result.counts.findings,
    )
    return FindingsUploadResponse(
        batch_id=body.batch_id, status=result.status, counts=result.counts
    )
