"""Clock-skew tolerance of device-token verification (app.devices.security).

A device's clock is often a little wrong (no NTP, drift). The server must not 401 every
heartbeat over a modest skew, yet device tokens must stay short-lived. These tests pin the
boundaries of that trade-off: leeway is applied to both a future-dated `iat` and an expired
`exp`, while the claimed lifetime is still capped.

Runs without a database and without pydantic-settings: `app.config` is stubbed if it cannot
be imported (the no-DB sandbox), and each test supplies its own settings by monkeypatch.
"""

import base64
import sys
import types
import uuid
from datetime import UTC, datetime

import jwt
import jwt.api_jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

try:  # app.config needs pydantic-settings, absent in the no-DB unit sandbox.
    import app.config  # noqa: F401
except Exception:
    _stub = types.ModuleType("app.config")
    _stub.get_settings = lambda: (_ for _ in ()).throw(  # replaced per test
        RuntimeError("monkeypatch security.get_settings")
    )
    sys.modules.setdefault("app.config", _stub)

import app.devices.security as security  # noqa: E402
from app.devices.security import DeviceTokenError, verify_device_token  # noqa: E402

AUD = "datashield-device-api"
LEEWAY = 180
MAX_LIFETIME = 300
NOW = 1_900_000_000  # fixed "server now" for every test


def _settings():
    return types.SimpleNamespace(
        device_token_audience=AUD,
        device_token_leeway_seconds=LEEWAY,
        device_token_max_lifetime_seconds=MAX_LIFETIME,
    )


@pytest.fixture(autouse=True)
def _pinned(monkeypatch):
    """Freeze the server clock at NOW (for both this code and PyJWT) and pin settings."""

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.fromtimestamp(NOW, tz or UTC)

    monkeypatch.setattr(security, "datetime", Frozen)
    monkeypatch.setattr(jwt.api_jwt, "datetime", Frozen)
    monkeypatch.setattr(security, "get_settings", _settings)


def _keypair():
    priv = Ed25519PrivateKey.generate()
    raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, base64.b64encode(raw).decode()


def _token(priv, *, iat, exp):
    device_id = uuid.uuid4()
    token = jwt.encode(
        {
            "sub": str(device_id),
            "aud": AUD,
            "iat": iat,
            "exp": exp,
            "jti": uuid.uuid4().hex,
        },
        priv,
        algorithm="EdDSA",
        headers={"kid": str(uuid.uuid4())},
    )
    return token, device_id


def test_fresh_token_is_accepted():
    priv, pub = _keypair()
    token, device_id = _token(priv, iat=NOW, exp=NOW + 120)
    assert verify_device_token(token, pub) == device_id


def test_clock_fast_within_leeway_is_accepted():
    # Device clock 150 s fast: iat is in the future but inside the 180 s leeway.
    priv, pub = _keypair()
    token, device_id = _token(priv, iat=NOW + 150, exp=NOW + 150 + 120)
    assert verify_device_token(token, pub) == device_id


def test_clock_fast_beyond_leeway_is_rejected():
    priv, pub = _keypair()
    token, _ = _token(priv, iat=NOW + 210, exp=NOW + 210 + 120)
    with pytest.raises(DeviceTokenError):
        verify_device_token(token, pub)


def test_clock_slow_within_leeway_is_accepted():
    # Device clock slow: the token already "expired" 150 s ago, inside the 180 s leeway.
    priv, pub = _keypair()
    token, device_id = _token(priv, iat=NOW - 270, exp=NOW - 150)
    assert verify_device_token(token, pub) == device_id


def test_expired_beyond_leeway_is_rejected():
    priv, pub = _keypair()
    token, _ = _token(priv, iat=NOW - 330, exp=NOW - 210)
    with pytest.raises(DeviceTokenError):
        verify_device_token(token, pub)


def test_overlong_lifetime_is_rejected_even_within_the_clock_window():
    # exp - iat exceeds the max lifetime: a device may not mint a long-lived token, however
    # well its clock is synced.
    priv, pub = _keypair()
    token, _ = _token(priv, iat=NOW, exp=NOW + MAX_LIFETIME + 1)
    with pytest.raises(DeviceTokenError):
        verify_device_token(token, pub)
