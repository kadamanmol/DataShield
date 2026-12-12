"""Liveness (/health) and component status (/v1/health)."""

from fastapi import APIRouter, Response
from sqlalchemy import text

from app.config import get_settings
from app.database.session import get_engine

router = APIRouter(tags=["health"])
VERSION = "0.1.0"


@router.get("/health", include_in_schema=False)
def liveness() -> dict:
    return {"status": "ok"}


def _check_database() -> dict:
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
            bypass = conn.execute(
                text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")
            ).scalar()
        # A role that bypasses RLS would silently disable tenant isolation: surface it loudly.
        if bypass:
            return {"status": "degraded", "detail": "application role bypasses row-level security"}
        return {"status": "ok", "row_level_security": "enforced"}
    except Exception:
        return {"status": "down"}


def _check_redis() -> dict:
    url = get_settings().redis_url
    if not url:
        return {"status": "not_configured"}
    try:
        import redis

        redis.Redis.from_url(url, socket_connect_timeout=1, socket_timeout=1).ping()
        return {"status": "ok"}
    except Exception:
        return {"status": "down"}


@router.get("/v1/health")
def health(response: Response) -> dict:
    components = {"database": _check_database(), "redis": _check_redis()}
    if components["database"]["status"] == "down":
        overall = "down"
        response.status_code = 503
    elif any(c["status"] in ("down", "degraded") for c in components.values()):
        overall = "degraded"
    else:
        overall = "ok"
    return {
        "status": overall,
        "version": VERSION,
        "environment": get_settings().environment,
        "components": components,
    }
