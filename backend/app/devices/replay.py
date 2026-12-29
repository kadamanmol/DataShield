"""Device token replay protection.

Every device token carries a random `jti`. After the signature has been verified, the server
records (credential id, jti) until the token can no longer pass the expiry check; a second use of
the same pair is refused. Rows carry organization_id and sit behind forced RLS like every other
tenant table, so they are written only after the tenant is known.
"""

import secrets
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.config import get_settings
from app.devices.upload_models import DeviceTokenUse

MAX_JTI_LENGTH = 128
# Roughly one request in this many also clears the tenant's expired rows (other credentials).
TENANT_SWEEP_ONE_IN = 100


class TokenReplayed(Exception):
    """The token is unusable for replay protection (bad jti) or was already used."""


def _claims_of_verified_token(token: str) -> tuple[str, datetime]:
    """Read jti and exp from a token whose signature and claims were ALREADY verified by
    `verify_device_token`. Never call this on an unverified token."""
    claims = jwt.decode(token, options={"verify_signature": False})
    jti = claims.get("jti")
    if not isinstance(jti, str) or not 0 < len(jti) <= MAX_JTI_LENGTH:
        raise TokenReplayed
    try:
        exp = datetime.fromtimestamp(int(claims["exp"]), UTC)
    except (KeyError, TypeError, ValueError, OverflowError):
        raise TokenReplayed from None
    return jti, exp


def record_token_use(
    db: Session, token: str, credential_id: uuid.UUID, organization_id: uuid.UUID
) -> None:
    """Record the token's jti or raise TokenReplayed. Requires the org context to be set."""
    jti, exp = _claims_of_verified_token(token)
    keep_until = exp + timedelta(seconds=get_settings().device_token_leeway_seconds)
    inserted = db.execute(
        insert(DeviceTokenUse)
        .values(
            credential_id=credential_id,
            jti=jti,
            organization_id=organization_id,
            expires_at=keep_until,
        )
        .on_conflict_do_nothing(index_elements=["credential_id", "jti"])
        .returning(DeviceTokenUse.jti)
    ).first()
    if inserted is None:
        raise TokenReplayed

    now = datetime.now(UTC)
    # This credential's expired rows: cheap (primary-key prefix) and keeps the table small.
    db.execute(
        delete(DeviceTokenUse).where(
            DeviceTokenUse.credential_id == credential_id, DeviceTokenUse.expires_at < now
        )
    )
    # Now and then, the whole tenant's (credentials that stopped calling, e.g. revoked ones).
    if secrets.randbelow(TENANT_SWEEP_ONE_IN) == 0:
        db.execute(delete(DeviceTokenUse).where(DeviceTokenUse.expires_at < now))
