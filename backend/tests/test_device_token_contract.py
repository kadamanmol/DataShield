"""The Go agent and the backend agree on the device-token format.

data-plane/agent/testdata/device_token_vector.json holds a token the Go agent produces
byte-for-byte (checked by the Go test TestSharedVectorMatchesBackend). Here the backend must
accept that exact token, with the clock frozen at the token's issue time.
"""

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import jwt.api_jwt
import pytest

import app.devices.security as security
from app.devices.security import DeviceTokenError, read_credential_id, verify_device_token

VECTOR = json.loads(
    (
        Path(__file__).resolve().parents[2] / "data-plane/agent/testdata/device_token_vector.json"
    ).read_text()
)


def _frozen_datetime(ts: int):
    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.fromtimestamp(ts, tz or UTC)

    return Frozen


@pytest.fixture
def frozen_clock(monkeypatch):
    frozen = _frozen_datetime(VECTOR["iat"] + 10)
    monkeypatch.setattr(jwt.api_jwt, "datetime", frozen)
    monkeypatch.setattr(security, "datetime", frozen)


def test_backend_accepts_token_made_by_go_agent(frozen_clock):
    token = VECTOR["token"]
    assert read_credential_id(token).credential_id == uuid.UUID(VECTOR["credential_id"])
    assert verify_device_token(token, VECTOR["public_key_b64"]) == uuid.UUID(VECTOR["device_id"])


def test_backend_rejects_tampered_go_token(frozen_clock):
    header, claims, sig = VECTOR["token"].split(".")
    flipped = sig[:-2] + ("A" if sig[-2] != "A" else "B") + sig[-1]
    with pytest.raises(DeviceTokenError):
        verify_device_token(f"{header}.{claims}.{flipped}", VECTOR["public_key_b64"])
