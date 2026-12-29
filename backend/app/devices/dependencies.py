"""Device authentication: the agent-side counterpart of get_current_user + get_tenant.

The tenant is derived ONLY from the device's credential row, never from anything the device
sends. Order matters: look up the credential through the narrow lookup policy, verify the
signature, clear the lookup setting, then set the organization context and load the device
under ordinary RLS.
"""

import logging
import uuid
from dataclasses import dataclass

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.database.session import get_db, set_org_context
from app.devices.models import Device, DeviceCredential
from app.devices.security import DeviceTokenError, read_credential_id, verify_device_token

log = logging.getLogger("datashield.devices")
_bearer = HTTPBearer(auto_error=False)


@dataclass
class DeviceContext:
    db: Session
    device: Device
    organization_id: uuid.UUID
    credential_id: uuid.UUID


def _unauthorized() -> HTTPException:
    return HTTPException(401, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})


def _set_lookup(db: Session, name: str, value: str) -> None:
    db.execute(text("SELECT set_config(:n, :v, true)"), {"n": name, "v": value})


def get_device(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> DeviceContext:
    if creds is None:
        raise _unauthorized()
    try:
        credential_id = read_credential_id(creds.credentials).credential_id
    except DeviceTokenError:
        raise _unauthorized() from None

    _set_lookup(db, "app.lookup_credential_id", str(credential_id))
    cred = db.execute(
        select(DeviceCredential).where(DeviceCredential.id == credential_id)
    ).scalar_one_or_none()
    _set_lookup(db, "app.lookup_credential_id", "")
    if cred is None or cred.revoked_at is not None:
        raise _unauthorized()

    try:
        device_id = verify_device_token(creds.credentials, cred.public_key)
    except DeviceTokenError:
        raise _unauthorized() from None
    if device_id != cred.device_id:
        raise _unauthorized()

    set_org_context(db, cred.organization_id)
    device = db.execute(select(Device).where(Device.id == device_id)).scalar_one_or_none()
    if device is None or device.status != "active":
        raise _unauthorized()
    return DeviceContext(db, device, cred.organization_id, cred.id)
