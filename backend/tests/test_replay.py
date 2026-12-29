"""Device token replay protection: each token id (jti) is accepted once per credential."""

import uuid

import pytest
from sqlalchemy import text

from tests.test_devices import Agent, _new_token


@pytest.fixture
def agent(client, make_account, make_org):
    owner = make_account("owner")
    org_id = make_org(owner, "Replay Co")["id"]
    a = Agent()
    assert a.enroll(client, _new_token(client, owner, org_id)).status_code == 201
    return a


def test_a_token_works_once(client, agent):
    tok = agent.token()
    assert agent.heartbeat(client, tok).status_code == 200
    assert agent.heartbeat(client, tok).status_code == 401
    assert agent.heartbeat(client).status_code == 200  # a fresh token still works


def test_a_replay_is_refused_on_findings_too(client, agent):
    tok = agent.token()
    assert agent.heartbeat(client, tok).status_code == 200
    r = client.post(
        "/v1/devices/findings",
        json={},
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r.status_code == 401


def test_a_failed_request_still_uses_up_its_token(client, agent):
    tok = agent.token()
    # Authenticated, then rejected for its body: the token is spent anyway.
    r = client.post("/v1/devices/findings", json={}, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 422
    assert agent.heartbeat(client, tok).status_code == 401


def test_jti_is_per_credential_and_bounded(client, agent, make_account, make_org):
    owner = make_account("other")
    org_id = make_org(owner, "Other Replay Co")["id"]
    other = Agent()
    other.enroll(client, _new_token(client, owner, org_id))
    jti = uuid.uuid4().hex
    assert agent.heartbeat(client, agent.token(jti=jti)).status_code == 200
    assert other.heartbeat(client, other.token(jti=jti)).status_code == 200
    assert agent.heartbeat(client, agent.token(jti="j" * 129)).status_code == 401
    assert agent.heartbeat(client, agent.token(jti="")).status_code == 401


def test_uses_are_tenant_rows_and_expired_ones_are_cleared(client, agent, admin_engine):
    assert agent.heartbeat(client).status_code == 200
    with admin_engine.begin() as c:
        row = c.execute(
            text(
                "SELECT organization_id::text AS org, expires_at > now() AS live "
                "FROM device_token_uses WHERE credential_id = :c"
            ),
            {"c": agent.credential_id},
        ).one()
        assert row.org == agent.organization_id and row.live
        c.execute(
            text(
                "INSERT INTO device_token_uses (credential_id, jti, organization_id, expires_at) "
                "VALUES (:c, 'old', :o, now() - interval '1 hour')"
            ),
            {"c": agent.credential_id, "o": agent.organization_id},
        )
    assert agent.heartbeat(client).status_code == 200
    with admin_engine.connect() as c:
        left = c.execute(
            text("SELECT count(*) FROM device_token_uses WHERE credential_id = :c AND jti = 'old'"),
            {"c": agent.credential_id},
        ).scalar()
    assert left == 0
