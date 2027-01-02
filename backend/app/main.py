import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import VERSION
from app.api.health import router as health_router
from app.api.router import api_router
from app.common.errors import install_error_handling
from app.common.pagination import NEXT_CURSOR_HEADER
from app.config import get_settings

log = logging.getLogger("datashield")


def create_app() -> FastAPI:
    settings = get_settings()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if settings.is_production and settings.allow_self_registration:
        log.warning("ALLOW_SELF_REGISTRATION=true in production: anyone can create an account")
    app = FastAPI(
        title="DataShield Control Plane API",
        version=VERSION,
        openapi_url=None if settings.is_production else "/v1/openapi.json",
        docs_url=None if settings.is_production else "/v1/docs",
        redoc_url=None,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Organization-ID", "X-Request-ID"],
        expose_headers=[NEXT_CURSOR_HEADER],
    )
    install_error_handling(app)
    app.include_router(health_router)
    app.include_router(api_router)
    return app


app = create_app()
