"""Device enrollment, device login, revocation and tenant isolation for devices."""

import base64
import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sqlalchemy import text

from app.config import get_settings

BAD = "Invalid or expired enrollment token"


class Agent:
    """A fake DataShield agent: its own key pair, enrolled once, signs every call."""

    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        raw = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.public_key = base64.b64encode(raw).decode()
        self.device_id = self.credential_id = self.organization_id = None

    def body(self, token: str, **overrides) -> dict:
        b = {
            "enrollment_token": token,
            "public_key": self.public_key,
            "name": "test-mac",
            "platform": "macos",
            "os_version": "15.2",
            "agent_version": "0.1.0",
        }
        b.update(overrides)
        return b

    def enroll(self, client, token: str):
        r = client.post("/v1/devices/enroll", json=self.body(token))
        if r.status_code == 201:
            j = r.json()
            self.device_id, self.credential_id = j["device_id"], j["credential_id"]
            self.organization_id = j["organization_id"]
        return r

    def token(self, key=None, kid=None, **claims) -> str:
        s = get_settings()
        now = datetime.now(UTC)
        c = {
            "sub": self.device_id,
            "aud": s.device_token_audience,
            "iat": now,
            "exp": now + timedelta(minutes=2),
            "jti": uuid.uuid4().hex,
        }
        c.update(claims)
        return jwt.encode(
            c,
            key or self.key,
            algorithm="EdDSA",
            headers={"kid": kid or self.credential_id},
        )

    def heartbeat(self, client, tok: str | None = None):
        return client.post(
            "/v1/devices/heartbeat",
            json={"agent_version": "0.1.1"},
            headers={"Authorization": f"Bearer {tok or self.token()}"},
        )


@pytest.fixture
def org(client, make_account, make_org):
    owner = make_account("owner")
    o = make_org(owner, "Device Co")
    return owner, o["id"]


def _new_token(client, account, org_id) -> str:
    r = client.post(f"/v1/organizations/{org_id}/device-enrollment-tokens", headers=account.headers)
    assert r.status_code == 201, r.text
    return r.json()["token"]


def test_enroll_heartbeat_and_list(client, org):
    owner, org_id = org
    agent = Agent()
    r = agent.enroll(client, _new_token(client, owner, org_id))
    assert r.status_code == 201, r.text
    assert agent.organization_id == org_id
    assert agent.heartbeat(client).status_code == 200

    devices = client.get(f"/v1/organizations/{org_id}/devices", headers=owner.headers).json()
    assert [d["id"] for d in devices] == [agent.device_id]
    assert devices[0]["status"] == "active" and devices[0]["agent_version"] == "0.1.1"

    actions = {
        a["action"]
        for a in client.get(f"/v1/organizations/{org_id}/audit-logs", headers=owner.headers).json()
    }
    assert {"device.enrollment_token_created", "device.enrolled"} <= actions


def test_enrollment_token_works_once(client, org):
    owner, org_id = org
    token = _new_token(client, owner, org_id)
    assert Agent().enroll(client, token).status_code == 201
    r = Agent().enroll(client, token)
    assert r.status_code == 401 and r.json()["error"]["message"] == BAD


def test_expired_and_unknown_tokens_fail_the_same_way(client, org, admin_engine):
    owner, org_id = org
    token = _new_token(client, owner, org_id)
    with admin_engine.begin() as c:
        c.execute(
            text("UPDATE device_enrollment_tokens SET expires_at = now() - interval '1 minute'")
        )
    for t in (token, "dsenr_" + "x" * 43):
        r = Agent().enroll(client, t)
        assert r.status_code == 401 and r.json()["error"]["message"] == BAD


def test_token_is_stored_only_as_a_hash(client, org, admin_engine):
    owner, org_id = org
    token = _new_token(client, owner, org_id)
    with admin_engine.connect() as c:
        rows = c.execute(text("SELECT row_to_json(t)::text FROM device_enrollment_tokens t")).all()
    assert rows and all(token not in r[0] for r in rows)


def test_bad_public_key_is_rejected_without_burning_the_token(client, org):
    owner, org_id = org
    token = _new_token(client, owner, org_id)
    agent = Agent()
    for bad in ("not base64!", base64.b64encode(b"short").decode()):
        r = client.post("/v1/devices/enroll", json=agent.body(token, public_key=bad))
        assert r.status_code == 422
        assert token not in r.text  # validation errors never echo input
    assert agent.enroll(client, token).status_code == 201


def test_only_admins_issue_tokens_and_revoke(client, org, make_account):
    owner, org_id = org
    viewer = make_account("viewer")
    client.post(
        f"/v1/organizations/{org_id}/members",
        json={"email": viewer.email, "role": "viewer"},
        headers=owner.headers,
    )
    agent = Agent()
    agent.enroll(client, _new_token(client, owner, org_id))
    r = client.post(f"/v1/organizations/{org_id}/device-enrollment-tokens", headers=viewer.headers)
    assert r.status_code == 403
    r = client.post(
        f"/v1/organizations/{org_id}/devices/{agent.device_id}/revoke", headers=viewer.headers
    )
    assert r.status_code == 403
    assert (
        client.get(f"/v1/organizations/{org_id}/devices", headers=viewer.headers).status_code == 200
    )


def test_revoking_a_device_stops_its_next_call(client, org):
    owner, org_id = org
    agent = Agent()
    agent.enroll(client, _new_token(client, owner, org_id))
    assert agent.heartbeat(client).status_code == 200
    r = client.post(
        f"/v1/organizations/{org_id}/devices/{agent.device_id}/revoke", headers=owner.headers
    )
    assert r.status_code == 200 and r.json()["status"] == "revoked"
    assert agent.heartbeat(client).status_code == 401
    actions = [
        a["action"]
        for a in client.get(f"/v1/organizations/{org_id}/audit-logs", headers=owner.headers).json()
    ]
    assert "device.revoked" in actions


def test_device_tokens_are_strictly_checked(client, org):
    owner, org_id = org
    agent = Agent()
    agent.enroll(client, _new_token(client, owner, org_id))
    now = datetime.now(UTC)
    s = get_settings()
    bad_tokens = [
        agent.token(key=Ed25519PrivateKey.generate()),  # wrong key
        agent.token(aud="datashield-api"),  # user-token audience
        agent.token(iat=now - timedelta(minutes=10), exp=now - timedelta(minutes=5)),  # expired
        agent.token(  # longer than the allowed lifetime
            exp=now + timedelta(seconds=s.device_token_max_lifetime_seconds + 120)
        ),
        agent.token(iat=now + timedelta(minutes=10), exp=now + timedelta(minutes=11)),  # future
        agent.token(sub=str(uuid.uuid4())),  # another device id
        agent.token(kid=str(uuid.uuid4())),  # unknown credential
        agent.token(jti=None),  # missing jti
        jwt.encode({"sub": agent.device_id}, key=None, algorithm="none"),
        jwt.encode(
            {"sub": agent.device_id, "aud": s.device_token_audience},
            "a-guessed-shared-secret-a-guessed-shared-secret",
            algorithm="HS256",
            headers={"kid": agent.credential_id},
        ),
        "not-a-jwt",
    ]
    for tok in bad_tokens:
        assert agent.heartbeat(client, tok).status_code == 401, tok
    assert agent.heartbeat(client).status_code == 200


def test_devices_never_cross_tenants(client, org, make_account, make_org):
    owner, org_id = org
    mallory = make_account("mallory")
    other = make_org(mallory, "Other Co")["id"]
    agent = Agent()
    agent.enroll(client, _new_token(client, owner, org_id))

    # The other org's admin cannot see or revoke it, and cannot reach it through their own org.
    assert client.get(f"/v1/organizations/{other}/devices", headers=mallory.headers).json() == []
    r = client.post(
        f"/v1/organizations/{other}/devices/{agent.device_id}/revoke", headers=mallory.headers
    )
    assert r.status_code == 404
    r = client.get(f"/v1/organizations/{org_id}/devices", headers=mallory.headers)
    assert r.status_code == 404

    # A token from the other org enrolls into the other org only.
    other_agent = Agent()
    other_agent.enroll(client, _new_token(client, mallory, other))
    assert other_agent.organization_id == other
    mine = client.get(f"/v1/organizations/{org_id}/devices", headers=owner.headers).json()
    assert [d["id"] for d in mine] == [agent.device_id]


def _scalar(engine, sql, settings: dict, **params):
    with engine.begin() as conn:
        for k, v in settings.items():
            conn.execute(text("SELECT set_config(:k, :v, true)"), {"k": k, "v": v})
        return conn.execute(text(sql), params).scalar()


def test_lookup_policies_expose_only_an_exact_match(client, org, app_engine):
    from app.devices.security import hash_enrollment_token

    owner, org_id = org
    token = _new_token(client, owner, org_id)
    agent = Agent()
    agent.enroll(client, _new_token(client, owner, org_id))

    q = "SELECT count(*) FROM device_enrollment_tokens"
    assert _scalar(app_engine, q, {}) == 0
    assert _scalar(app_engine, q, {"app.lookup_token_hash": "0" * 64}) == 0
    assert _scalar(app_engine, q, {"app.lookup_token_hash": hash_enrollment_token(token)}) == 1

    q = "SELECT count(*) FROM device_credentials"
    assert _scalar(app_engine, q, {"app.lookup_credential_id": str(uuid.uuid4())}) == 0
    assert _scalar(app_engine, q, {"app.lookup_credential_id": agent.credential_id}) == 1
    # A lookup never opens the devices table or lets anyone write.
    assert (
        _scalar(
            app_engine,
            "SELECT count(*) FROM devices",
            {"app.lookup_credential_id": agent.credential_id},
        )
        == 0
    )


def test_enrollment_is_rate_limited(client, org, monkeypatch):
    import redis

    s = get_settings()
    r = redis.Redis.from_url(s.redis_url)
    for k in r.scan_iter("ratelimit:device-enroll:*"):
        r.delete(k)
    monkeypatch.setattr(s, "device_enroll_rate_limit_per_minute", 3)
    codes = [Agent().enroll(client, "dsenr_" + "y" * 43).status_code for _ in range(5)]
    assert codes[:3] == [401, 401, 401] and codes[3:] == [429, 429]
    for k in r.scan_iter("ratelimit:device-enroll:*"):
        r.delete(k)
