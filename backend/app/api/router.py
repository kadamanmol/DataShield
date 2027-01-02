from fastapi import APIRouter

from app.auth.router import router as auth_router
from app.cloud.router import router as cloud_router
from app.devices.findings_router import router as device_findings_router
from app.devices.mcp_events_router import agent_router as device_mcp_events_router
from app.devices.mcp_events_router import org_router as mcp_activity_router
from app.devices.router import admin_router as device_admin_router
from app.devices.router import agent_router as device_agent_router
from app.explain.router import router as explain_router
from app.exposure.router import router as exposure_router
from app.organizations.router import router as organizations_router
from app.overview.router import router as overview_router
from app.remediation.router import router as remediation_router

api_router = APIRouter(prefix="/v1")
api_router.include_router(auth_router)
api_router.include_router(organizations_router)
api_router.include_router(device_admin_router)
api_router.include_router(device_agent_router)
api_router.include_router(device_findings_router)
api_router.include_router(device_mcp_events_router)
api_router.include_router(mcp_activity_router)
api_router.include_router(exposure_router)
api_router.include_router(explain_router)
api_router.include_router(cloud_router)
api_router.include_router(remediation_router)
api_router.include_router(overview_router)
