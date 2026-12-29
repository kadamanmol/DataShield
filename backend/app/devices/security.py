"""Enrollment tokens and device tokens.

Enrollment token: 256-bit random, shown once, stored only as SHA-256.
Device token: a short-lived JWT the device signs with its own Ed25519 key. Header `kid` is the
credential id; the server verifies against the stored public key. Nothing stored server-side
lets anyone act as a device.
"""

import base64
import binascii
import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.config import get_settings

# Not secrets: a public prefix (makes leaked tokens easy to spot) and an algorithm name.
ENROLLMENT_TOKEN_PREFIX = "dsenr_"  # noqa: S105  # nosec B105
DEVICE_TOKEN_ALGORITHM = "EdDSA"  # noqa: S105  # nosec B105


def new_enrollment_token() -> tuple[str, str]:
    token = ENROLLMENT_TOKEN_PREFIX + secrets.token_urlsafe(32)
    return token, hash_enrollment_token(token)


def hash_enrollment_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def load_public_key(encoded: str) -> Ed25519PublicKey:
    """`encoded` is standard base64 of the raw 32-byte Ed25519 public key. Raises ValueError."""
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("public_key must be base64") from None
    if len(raw) != 32:
        raise ValueError("public_key must be a raw 32-byte Ed25519 key")
    return Ed25519PublicKey.from_public_bytes(raw)


class DeviceTokenError(Exception):
    """Any problem with a device token. Callers answer 401 without detail."""


@dataclass(frozen=True)
class UnverifiedDeviceToken:
    credential_id: uuid.UUID


def read_credential_id(token: str) -> UnverifiedDeviceToken:
    """Read the `kid` header WITHOUT trusting anything else yet."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        raise DeviceTokenError from None
    if header.get("alg") != DEVICE_TOKEN_ALGORITHM:
        raise DeviceTokenError
    try:
        return UnverifiedDeviceToken(uuid.UUID(str(header.get("kid"))))
    except ValueError:
        raise DeviceTokenError from None


def verify_device_token(token: str, public_key_b64: str) -> uuid.UUID:
    """Verify signature and claims; return the device id (`sub`)."""
    s = get_settings()
    try:
        claims = jwt.decode(
            token,
            load_public_key(public_key_b64),
            algorithms=[DEVICE_TOKEN_ALGORITHM],  # pinned: never 'none', never HMAC
            audience=s.device_token_audience,
            leeway=s.device_token_leeway_seconds,
            options={"require": ["exp", "iat", "sub", "aud", "jti"]},
        )
        device_id = uuid.UUID(str(claims["sub"]))
        iat, exp = int(claims["iat"]), int(claims["exp"])
    except (jwt.PyJWTError, ValueError, TypeError):
        raise DeviceTokenError from None
    now = int(datetime.now(UTC).timestamp())
    if exp - iat > s.device_token_max_lifetime_seconds:  # no long-lived device tokens
        raise DeviceTokenError
    if iat > now + s.device_token_leeway_seconds:  # issued in the future
        raise DeviceTokenError
    return device_id
