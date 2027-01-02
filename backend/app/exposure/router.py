"""Exposure read API for the dashboard: which AI tools on which devices reach which folders,
and which findings they can reach. Read-only; any member role (viewer and up). The tenant
comes from the membership (get_tenant) and RLS; fingerprints are never returned."""

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from app.common.pagination import Page
from app.exposure.queries import device_exposure, list_device_exposure
from app.exposure.schemas import DeviceExposure, DeviceExposureRow
from app.organizations.dependencies import TenantContext, get_tenant

router = APIRouter(prefix="/organizations/{org_id}", tags=["exposure"])


@router.get("/exposure/devices", response_model=list[DeviceExposureRow])
def list_devices_exposure(
    page: Page = Depends(), ctx: TenantContext = Depends(get_tenant)
) -> list[DeviceExposureRow]:
    """The organization's devices with their counts, most open high risks first, then most
    open high findings, one page at a time. The order is live: a device whose counts change
    while someone pages can move to a page already read, so start again for a fresh order."""
    return list_device_exposure(ctx.db, ctx.organization_id, page)


@router.get("/devices/{device_id}/exposure", response_model=DeviceExposure)
def get_device_exposure(
    device_id: uuid.UUID,
    status: Literal["open", "resolved", "all"] = Query(default="open"),
    ctx: TenantContext = Depends(get_tenant),
) -> DeviceExposure:
    """One device: its tools, their servers and the folders they reach, and its findings with
    the tools that can reach each one. status filters findings only."""
    result = device_exposure(ctx.db, ctx.organization_id, device_id, status)
    if result is None:
        raise HTTPException(404, "Device not found")
    return result
