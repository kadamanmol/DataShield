"""Device endpoints.

admin_router: people in the dashboard (user login + organization role).
agent_router: the DataShield agent on a device (enrollment token, then device token).
"""

import logging
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from app.audit import service as audit
from app.common.pagination import Page
from app.config import get_settings
from app.database.session import get_db, set_org_context
from app.devices import ratelimit
from app.devices.dependencies import DeviceContext, get_device
from app.devices.models import Device, DeviceCredential, DeviceEnrollmentToken
from app.devices.schemas import (
    DeviceOut,
    EnrollmentTokenOut,
    EnrollRequest,
    EnrollResponse,
    HeartbeatRequest,
    HeartbeatResponse,
)
from app.devices.security import hash_enrollment_token, new_enrollment_token
from app.organizations.dependencies import TenantContext, get_tenant, require_role
from app.organizations.roles import Role

log = logging.getLogger("datashield.devices")

admin_router = APIRouter(prefix="/organizations/{org_id}", tags=["devices"])
agent_router = APIRouter(prefix="/devices", tags=["device agent"])

_BAD_ENROLLMENT = "Invalid or expired enrollment token"  # one message for every failure


# ---------------------------------------------------------------- admin (dashboard) routes


@admin_router.post(
    "/device-enrollment-tokens",
    response_model=EnrollmentTokenOut,
    status_code=status.HTTP_201_CREATED,
)
def create_enrollment_token(
    ctx: TenantContext = Depends(require_role(Role.ADMIN)),
) -> EnrollmentTokenOut:
    token, token_hash = new_enrollment_token()
    expires_at = datetime.now(UTC) + timedelta(
        minutes=get_settings().device_enrollment_token_ttl_minutes
    )
    row = DeviceEnrollmentToken(
        organization_id=ctx.organization_id,
        token_hash=token_hash,
        created_by_user_id=ctx.user.id,
        expires_at=expires_at,
    )
    ctx.db.add(row)
    ctx.db.flush()
    audit.record(
        ctx.db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        action="device.enrollment_token_created",
        target_type="device_enrollment_token",
        target_id=str(row.id),
        details={"expires_at": expires_at.isoformat()},
        request_id=ctx.request_id,
    )
    ctx.db.commit()
    return EnrollmentTokenOut(id=row.id, token=token, expires_at=expires_at)


@admin_router.get("/devices", response_model=list[DeviceOut])
def list_devices(page: Page = Depends(), ctx: TenantContext = Depends(get_tenant)) -> list[Device]:
    """Newest enrollment first, one page at a time (app.common.pagination)."""
    rows = page.by_time(
        ctx.db,
        f"devices:{ctx.organization_id}",
        select(Device).where(Device.organization_id == ctx.organization_id),
        (Device.enrolled_at, Device.id),
        lambda r: (r.Device.enrolled_at, r.Device.id),
        descending=True,
    )
    return [r.Device for r in rows]


@admin_router.post("/devices/{device_id}/revoke", response_model=DeviceOut)
def revoke_device(
    device_id: uuid.UUID, ctx: TenantContext = Depends(require_role(Role.ADMIN))
) -> Device:
    device = ctx.db.execute(
        select(Device).where(Device.id == device_id, Device.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(404, "Device not found")
    now = datetime.now(UTC)
    if device.status != "revoked":
        device.status = "revoked"
        device.revoked_at = now
        ctx.db.execute(
            update(DeviceCredential)
            .where(DeviceCredential.device_id == device.id, DeviceCredential.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        audit.record(
            ctx.db,
            organization_id=ctx.organization_id,
            actor_user_id=ctx.user.id,
            action="device.revoked",
            target_type="device",
            target_id=str(device.id),
            request_id=ctx.request_id,
        )
        ctx.db.commit()
    return device


# ---------------------------------------------------------------- agent routes


@agent_router.post("/enroll", response_model=EnrollResponse, status_code=status.HTTP_201_CREATED)
def enroll(body: EnrollRequest, request: Request, db: Session = Depends(get_db)) -> EnrollResponse:
    ratelimit.enforce(request, "device-enroll", get_settings().device_enroll_rate_limit_per_minute)

    # 1. Find the token by its hash through the narrow lookup policy (tenant not known yet).
    db.execute(
        text("SELECT set_config('app.lookup_token_hash', :v, true)"),
        {"v": hash_enrollment_token(body.enrollment_token)},
    )
    token = db.execute(
        select(DeviceEnrollmentToken).where(
            DeviceEnrollmentToken.token_hash == hash_enrollment_token(body.enrollment_token)
        )
    ).scalar_one_or_none()
    db.execute(text("SELECT set_config('app.lookup_token_hash', '', true)"))
    now = datetime.now(UTC)
    if token is None or token.used_at is not None or token.expires_at <= now:
        log.info("device enrollment refused")  # never log the token
        raise HTTPException(401, _BAD_ENROLLMENT)

    # 2. The token decides the tenant. Claim it atomically so it works exactly once.
    set_org_context(db, token.organization_id)
    claimed = db.execute(
        update(DeviceEnrollmentToken)
        .where(DeviceEnrollmentToken.id == token.id, DeviceEnrollmentToken.used_at.is_(None))
        .values(used_at=now)
        .returning(DeviceEnrollmentToken.id)
    ).first()
    if claimed is None:
        db.rollback()
        raise HTTPException(401, _BAD_ENROLLMENT)

    device = Device(
        organization_id=token.organization_id,
        name=body.name,
        platform=body.platform,
        os_version=body.os_version,
        agent_version=body.agent_version,
        enrolled_by_user_id=token.created_by_user_id,
        last_seen_at=now,
    )
    db.add(device)
    db.flush()
    credential = DeviceCredential(
        organization_id=token.organization_id, device_id=device.id, public_key=body.public_key
    )
    db.add(credential)
    db.execute(
        update(DeviceEnrollmentToken)
        .where(DeviceEnrollmentToken.id == token.id)
        .values(used_by_device_id=device.id)
    )
    db.flush()
    audit.record(
        db,
        organization_id=token.organization_id,
        actor_user_id=None,
        action="device.enrolled",
        target_type="device",
        target_id=str(device.id),
        details={"platform": device.platform, "enrollment_token_id": str(token.id)},
        request_id=getattr(request.state, "request_id", None),
    )
    db.commit()
    return EnrollResponse(
        device_id=device.id, credential_id=credential.id, organization_id=token.organization_id
    )


@agent_router.post("/heartbeat", response_model=HeartbeatResponse)
def heartbeat(
    body: HeartbeatRequest, ctx: DeviceContext = Depends(get_device)
) -> HeartbeatResponse:
    now = datetime.now(UTC)
    ctx.device.last_seen_at = now
    if body.agent_version:
        ctx.device.agent_version = body.agent_version
    if body.os_version:
        ctx.device.os_version = body.os_version
    ctx.db.commit()
    return HeartbeatResponse(server_time=now)
