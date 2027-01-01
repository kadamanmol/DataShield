"""GET /v1/organizations/{org}/devices/{device}/explanations: plain-language explanations and
"fix these first" for a device's open findings. Read-only, any member role. Kept apart from the
exposure endpoint so the page never waits on a model."""

import logging
import uuid
from functools import lru_cache

from fastapi import APIRouter, Depends, HTTPException

from app.config import get_settings
from app.explain.cache import ExplanationCache
from app.explain.hosted import HostedExplainer
from app.explain.schemas import DeviceExplanations
from app.explain.service import explain_device
from app.exposure.queries import device_exposure
from app.organizations.dependencies import TenantContext, get_tenant

log = logging.getLogger(__name__)
router = APIRouter(prefix="/organizations/{org_id}", tags=["exposure"])


@lru_cache
def get_cache() -> ExplanationCache:
    settings = get_settings()
    redis = None
    if settings.redis_url:
        try:
            import redis as redis_lib

            redis = redis_lib.Redis.from_url(settings.redis_url, socket_timeout=1)
        except Exception:  # noqa: BLE001 - the cache is optional
            log.info("explain: Redis not available, caching in memory only")
    return ExplanationCache(redis)


@lru_cache
def get_model() -> HostedExplainer | None:
    settings = get_settings()
    if settings.explain_provider != "anthropic":
        return None
    try:
        return HostedExplainer.from_settings(
            api_key=settings.explain_api_key.get_secret_value() if settings.explain_api_key else "",
            model=settings.explain_model,
            timeout_seconds=settings.explain_timeout_seconds,
        )
    except Exception as exc:  # noqa: BLE001 - e.g. the anthropic package is missing
        log.warning(
            "explain: hosted model not available (%s); using built-in wording", type(exc).__name__
        )
        return None


@router.get("/devices/{device_id}/explanations", response_model=DeviceExplanations)
def get_device_explanations(
    device_id: uuid.UUID,
    ctx: TenantContext = Depends(get_tenant),
    cache: ExplanationCache = Depends(get_cache),
    model: HostedExplainer | None = Depends(get_model),
) -> DeviceExplanations:
    exposure = device_exposure(ctx.db, ctx.organization_id, device_id, "open")
    if exposure is None:
        raise HTTPException(404, "Device not found")
    return explain_device(exposure, cache, model)
