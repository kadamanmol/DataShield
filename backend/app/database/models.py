"""Imports every model so Alembic's metadata sees them. Add new models here."""

from app.audit.models import AuditLog  # noqa: F401
from app.auth.models import User  # noqa: F401
from app.cloud.models import CloudAccount, ScanJob  # noqa: F401
from app.database.base import Base  # noqa: F401
from app.devices.mcp_events_models import McpEvent  # noqa: F401
from app.devices.models import Device, DeviceCredential, DeviceEnrollmentToken  # noqa: F401
from app.devices.upload_models import DeviceTokenUse, DeviceUploadBatch  # noqa: F401
from app.exposure.models import AccessEdge, Accessor, Asset, Finding  # noqa: F401
from app.organizations.models import Membership, Organization  # noqa: F401
from app.remediation.models import Remediation, RemediationEvent  # noqa: F401
