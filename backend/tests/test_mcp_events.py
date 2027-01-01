"""Local MCP proxy events (wave 2, track 3): POST /v1/devices/mcp-events, the AI-005 / AI-006
risks built from them, and the MCP activity read API.

Data goes in through the real upload endpoints with a fake agent (a scan first, so the device's
MCP servers exist as accessors) and is read back as the dashboard would."""

import copy
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from app.rules.catalog import RULES
from tests.test_devices import Agent, _new_token
from tests.test_findings import DEFAULT_TOOLS, batch, upload

# DEFAULT_TOOLS: claude-desktop has "filesystem" (local) and "fetch" (can send out);
# claude-code has "project" (can send out).
AKIA_LIKE = "AKIA" + "Z" * 16  # a secret-shaped string that must never be stored or echoed


# ---------------------------------------------------------------- helpers


@pytest.fixture
def org(client, make_account, make_org):
    owner = make_account("owner")
    return owner, make_org(owner, "Proxy Co")["id"]


def enroll(client, owner, org_id) -> Agent:
    a = Agent()
    assert a.enroll(client, _new_token(client, owner, org_id)).status_code == 201
    return a


@pytest.fixture
def agent(client, org):
    owner, org_id = org
    a = enroll(client, owner, org_id)
    scan(client, a)
    return a


def scan(client, agent, **kw) -> dict:
    r = upload(client, agent, batch(**kw))
    assert r.status_code == 200, r.text
    return r.json()


def ago(**delta) -> str:
    return (datetime.now(UTC) - timedelta(**delta)).isoformat()


def ev(
    server="fetch",
    tool="claude-desktop",
    action="logged",
    direction="to_server",
    rules=(("aws-access-key-id", "high", 1),),
    tool_name="fetch",
    at=None,
    event_id=None,
) -> dict:
    return {
        "id": event_id or str(uuid.uuid4()),
        "at": at or ago(minutes=5),
        "tool_id": tool,
        "server_name": server,
        "direction": direction,
        "method": "tools/call",
        "tool_name": tool_name,
        "action": action,
        "rules": [{"rule_id": r, "severity": s, "count": n} for r, s, n in rules],
    }


def events_body(events=(), wrapped=()) -> dict:
    return {
        "schema_version": 1,
        "device_time": datetime.now(UTC).isoformat(),
        "wrapped_servers": [{"tool_id": t, "server_name": s} for t, s in wrapped],
        "events": list(events),
    }


def post_events(client, agent: Agent, body, tok: str | None = None, **kw):
    content = body if isinstance(body, bytes | str) else json.dumps(body)
    return client.post(
        "/v1/devices/mcp-events",
        content=content,
        headers={
            "Authorization": f"Bearer {tok or agent.token()}",
            "Content-Type": "application/json",
        },
        **kw,
    )


def send(client, agent, events=(), wrapped=()) -> int:
    r = post_events(client, agent, events_body(events, wrapped))
    assert r.status_code == 200, r.text
    assert set(r.json()) == {"accepted"}
    return r.json()["accepted"]


def rows(engine, sql: str, **params):
    with engine.connect() as c:
        return c.execute(text(sql), params).mappings().all()


def event_count(engine, device_id) -> int:
    return rows(engine, "SELECT count(*) AS n FROM mcp_events WHERE device_id = :d", d=device_id)[
        0
    ]["n"]


def accessor_id(engine, device_id, tool_id, server) -> str:
    return str(
        rows(
            engine,
            "SELECT id FROM accessors WHERE external_key = :k",
            k=f"device:{device_id}:{tool_id}/mcp/{server}",
        )[0]["id"]
    )


def risks(client, org, agent, status="open") -> list[dict]:
    owner, org_id = org
    r = client.get(
        f"/v1/organizations/{org_id}/devices/{agent.device_id}/exposure",
        headers=owner.headers,
        params={"status": status},
    )
    assert r.status_code == 200, r.text
    return r.json()["risks"]


def mcp_risks(client, org, agent, status="open") -> list[dict]:
    return [r for r in risks(client, org, agent, status) if r["rule_id"] in ("AI-005", "AI-006")]


def brief(items: list[dict]) -> list[tuple]:
    return sorted(
        (
            r["rule_id"],
            r["severity"],
            r["status"],
            r["subject"]["path"],
            r["evidence"]["secret_rule_id"],
        )
        for r in items
    )


def activity(client, org, agent) -> dict:
    owner, org_id = org
    r = client.get(
        f"/v1/organizations/{org_id}/devices/{agent.device_id}/mcp-activity",
        headers=owner.headers,
    )
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------- upload


def test_upload_stores_events_on_their_accessors(client, org, agent, admin_engine):
    owner, org_id = org
    known = ev()
    unknown = ev(server="not-scanned-yet", tool="cursor", action="redacted", tool_name="")
    assert send(client, agent, [known, unknown]) == 2

    stored = {
        str(r["id"]): r
        for r in rows(
            admin_engine,
            "SELECT * FROM mcp_events WHERE device_id = :d",
            d=agent.device_id,
        )
    }
    assert set(stored) == {known["id"], unknown["id"]}
    k = stored[known["id"]]
    assert str(k["organization_id"]) == org_id and str(k["device_id"]) == agent.device_id
    assert str(k["accessor_id"]) == accessor_id(
        admin_engine, agent.device_id, "claude-desktop", "fetch"
    )
    assert (k["tool_id"], k["server_name"], k["direction"], k["method"], k["tool_name"]) == (
        "claude-desktop",
        "fetch",
        "to_server",
        "tools/call",
        "fetch",
    )
    assert k["action"] == "logged"
    assert k["rules"] == [{"rule_id": "aws-access-key-id", "severity": "high", "count": 1}]
    assert k["received_at"] >= k["at"]
    # A server the scans have not reported keeps no accessor.
    assert stored[unknown["id"]]["accessor_id"] is None

    # Audit: one event, counts only.
    logs = client.get(f"/v1/organizations/{org_id}/audit-logs", headers=owner.headers).json()
    audits = [a for a in logs if a["action"] == "device.mcp_events_uploaded"]
    assert len(audits) == 1
    assert audits[0]["details"]["accepted"] == 2
    assert audits[0]["details"]["unknown_servers"] == 1
    dumped = json.dumps(audits[0])
    assert "fetch" not in dumped and "aws-access-key-id" not in dumped


def test_only_schema_columns_are_stored(admin_engine, client, agent):
    send(client, agent, [ev()])
    cols = rows(
        admin_engine,
        "SELECT column_name FROM information_schema.columns WHERE table_name = 'mcp_events' "
        "ORDER BY column_name",
    )
    assert [c["column_name"] for c in cols] == sorted(
        [
            "id",
            "organization_id",
            "device_id",
            "accessor_id",
            "tool_id",
            "server_name",
            "direction",
            "method",
            "tool_name",
            "action",
            "rules",
            "at",
            "received_at",
        ]
    )


def test_replayed_event_ids_are_ignored(client, agent, admin_engine):
    a, b = ev(), ev(action="blocked")
    assert send(client, agent, [a, b]) == 2
    assert send(client, agent, [a, b]) == 0
    # A resend with different content changes nothing either.
    assert send(client, agent, [{**a, "action": "redacted", "server_name": "filesystem"}]) == 0
    assert send(client, agent, [a, ev()]) == 1
    # The same id twice in one batch is stored once.
    c = ev()
    assert send(client, agent, [c, c]) == 1
    assert event_count(admin_engine, agent.device_id) == 4
    row = rows(admin_engine, "SELECT action, server_name FROM mcp_events WHERE id = :i", i=a["id"])
    assert dict(row[0]) == {"action": "logged", "server_name": "fetch"}


def test_concurrent_resends_store_once(client, agent, admin_engine):
    from concurrent.futures import ThreadPoolExecutor

    body = events_body([ev(), ev(), ev()])
    tokens = [agent.token() for _ in range(4)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda t: post_events(client, agent, body, tok=t), tokens))
    assert all(r.status_code == 200 for r in results), [r.text for r in results]
    assert sum(r.json()["accepted"] for r in results) == 3
    assert event_count(admin_engine, agent.device_id) == 3


def test_empty_batch_is_fine(client, agent, admin_engine):
    assert send(client, agent) == 0
    assert event_count(admin_engine, agent.device_id) == 0


def test_event_time_ahead_of_the_server_is_capped(client, agent, admin_engine):
    future = (datetime.now(UTC) + timedelta(days=400)).isoformat()
    send(client, agent, [ev(at=future)])
    r = rows(
        admin_engine,
        "SELECT at, received_at FROM mcp_events WHERE device_id = :d",
        d=agent.device_id,
    )
    assert r[0]["at"] <= r[0]["received_at"] + timedelta(seconds=5)


def test_upload_updates_last_seen(client, org, agent):
    owner, org_id = org
    send(client, agent)
    devices = client.get(f"/v1/organizations/{org_id}/devices", headers=owner.headers).json()
    assert devices[0]["last_seen_at"] is not None


# ---------------------------------------------------------------- auth and limits


def test_upload_needs_a_device_token(client, org, agent):
    owner, _ = org
    assert client.post("/v1/devices/mcp-events", json=events_body()).status_code == 401
    r = client.post("/v1/devices/mcp-events", json=events_body(), headers=owner.headers)
    assert r.status_code == 401


def test_a_device_token_works_once(client, agent):
    tok = agent.token()
    assert post_events(client, agent, events_body(), tok=tok).status_code == 200
    assert post_events(client, agent, events_body(), tok=tok).status_code == 401


def test_revoked_device_cannot_upload(client, org, agent):
    owner, org_id = org
    r = client.post(
        f"/v1/organizations/{org_id}/devices/{agent.device_id}/revoke", headers=owner.headers
    )
    assert r.status_code == 200
    assert post_events(client, agent, events_body([ev()])).status_code == 401


def test_token_signed_by_another_key_is_refused(client, agent):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    forged = agent.token(key=Ed25519PrivateKey.generate())
    assert post_events(client, agent, events_body(), tok=forged).status_code == 401


def test_body_over_two_mib_is_refused(client, agent, admin_engine):
    big = json.dumps(events_body()).encode()[:-1] + b', "pad": "'
    big += b"a" * (2 * 1024 * 1024) + b'"}'
    assert post_events(client, agent, big).status_code == 413

    def chunks():
        for i in range(0, len(big), 65536):
            yield big[i : i + 65536]

    r = client.post(
        "/v1/devices/mcp-events",
        content=chunks(),
        headers={"Authorization": f"Bearer {agent.token()}"},
    )
    assert r.status_code == 413
    assert event_count(admin_engine, agent.device_id) == 0


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(lambda: events_body([{**ev(), "arguments": {"key": AKIA_LIKE}}]), id="args"),
        pytest.param(lambda: events_body([{**ev(), "result": AKIA_LIKE}]), id="result"),
        pytest.param(
            lambda: events_body(
                [
                    {
                        **ev(),
                        "rules": [
                            {"rule_id": "x", "severity": "high", "count": 1, "value": AKIA_LIKE}
                        ],
                    }
                ]
            ),
            id="rule-value",
        ),
        pytest.param(lambda: events_body([ev(tool_name=AKIA_LIKE + " and more")]), id="text"),
        pytest.param(lambda: events_body([ev(rules=((AKIA_LIKE, "high", 1),))]), id="rule-id"),
        pytest.param(lambda: events_body([ev(action="allowed")]), id="action"),
        pytest.param(lambda: events_body([ev(direction="sideways")]), id="direction"),
        pytest.param(lambda: events_body([ev(rules=())]), id="no-rules"),
        pytest.param(lambda: events_body([ev(rules=(("x", "high", 0),))]), id="count-zero"),
        pytest.param(lambda: events_body([ev(server="s" * 101)]), id="server-long"),
        pytest.param(lambda: events_body([ev(at="2027-01-01T10:00:00")]), id="naive-time"),
        pytest.param(lambda: events_body([ev()] * 1001), id="1001-events"),
        pytest.param(lambda: {**events_body(), "schema_version": 2}, id="version"),
        pytest.param(lambda: {**events_body(), "extra": AKIA_LIKE}, id="extra"),
    ],
)
def test_invalid_bodies_get_422_without_echo(client, agent, admin_engine, bad):
    r = post_events(client, agent, bad())
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "validation_error"
    assert AKIA_LIKE not in r.text
    assert event_count(admin_engine, agent.device_id) == 0


def test_malformed_json_gets_422(client, agent):
    assert post_events(client, agent, b"{not json").status_code == 422


def test_uploads_are_rate_limited_per_device(client, agent, monkeypatch):
    import redis

    from app.config import get_settings
    from app.devices import mcp_events_router

    r = redis.Redis.from_url(get_settings().redis_url)
    monkeypatch.setattr(mcp_events_router, "MCP_EVENTS_UPLOADS_PER_MINUTE", 2)
    try:
        codes = [post_events(client, agent, events_body()).status_code for _ in range(3)]
        assert codes == [200, 200, 429]
    finally:
        for k in r.scan_iter("ratelimit:device-mcp-events:*"):
            r.delete(k)


# ---------------------------------------------------------------- wrapped servers


def wrapped_flags(engine, device_id) -> dict[str, object]:
    return {
        r["name"]: (r["attributes"] or {}).get("wrapped")
        for r in rows(
            engine,
            "SELECT name, attributes FROM accessors WHERE source_id = :d "
            "AND accessor_type = 'mcp_server'",
            d=device_id,
        )
    }


def test_wrapped_servers_follow_the_latest_batch(client, agent, admin_engine):
    assert wrapped_flags(admin_engine, agent.device_id) == {
        "filesystem": None,
        "fetch": None,
        "project": None,
    }
    send(client, agent, wrapped=[("claude-desktop", "fetch"), ("cursor", "never-scanned")])
    assert wrapped_flags(admin_engine, agent.device_id) == {
        "filesystem": False,
        "fetch": True,
        "project": False,
    }
    # A rescan keeps the flags; only an events upload (or a scan that reports them) moves them.
    scan(client, agent, complete=True)
    assert wrapped_flags(admin_engine, agent.device_id)["fetch"] is True
    send(client, agent, wrapped=[("claude-code", "project")])
    assert wrapped_flags(admin_engine, agent.device_id) == {
        "filesystem": False,
        "fetch": False,
        "project": True,
    }
    send(client, agent)
    assert set(wrapped_flags(admin_engine, agent.device_id).values()) == {False}


def test_a_scan_may_report_wrapped_servers(client, agent, admin_engine):
    tools = copy.deepcopy(DEFAULT_TOOLS)
    tools[0]["servers"][1]["wrapped"] = True  # fetch
    tools[0]["servers"][0]["wrapped"] = False  # filesystem
    scan(client, agent, tools=tools)
    assert wrapped_flags(admin_engine, agent.device_id) == {
        "filesystem": False,
        "fetch": True,
        "project": None,  # not reported: unchanged
    }


# ---------------------------------------------------------------- tenants and devices


def test_tenants_and_devices_stay_apart(
    client, org, agent, make_account, make_org, admin_engine, app_engine
):
    owner, org_a = org
    mallory = make_account("mallory")
    org_b = make_org(mallory, "Other Co")["id"]
    agent_b = enroll(client, mallory, org_b)  # no scan: knows no servers
    sibling = enroll(client, owner, org_a)  # same org, no scan

    shared = ev()
    assert send(client, agent, [shared]) == 1
    # The same event id from another tenant is that tenant's own event.
    assert send(client, agent_b, [shared]) == 1
    # Another device never lands on this device's accessors.
    assert send(client, sibling, [ev()]) == 1
    for a in (agent_b, sibling):
        r = rows(
            admin_engine, "SELECT accessor_id FROM mcp_events WHERE device_id = :d", d=a.device_id
        )
        assert [x["accessor_id"] for x in r] == [None]
    assert mcp_risks(client, org, sibling) == []
    assert len(mcp_risks(client, org, agent)) == 1

    # Through RLS each organization sees only its own events.
    def count(org_id):
        with app_engine.begin() as c:
            c.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": org_id})
            return c.execute(
                text(
                    "SELECT count(*), count(*) FILTER (WHERE organization_id <> :o) FROM mcp_events"
                ),
                {"o": org_id},
            ).one()

    assert tuple(count(org_a)) == (2, 0)
    assert tuple(count(org_b)) == (1, 0)

    # Org B can't read org A's device activity, and its list has only its own device.
    r = client.get(
        f"/v1/organizations/{org_b}/devices/{agent.device_id}/mcp-activity",
        headers=mallory.headers,
    )
    assert r.status_code == 404
    listed = client.get(f"/v1/organizations/{org_b}/mcp-activity", headers=mallory.headers)
    assert [x["device_id"] for x in listed.json()] == [agent_b.device_id]
    # Someone outside the organization gets nothing.
    r = client.get(f"/v1/organizations/{org_a}/mcp-activity", headers=mallory.headers)
    assert r.status_code in (403, 404)


def test_app_role_cannot_change_or_delete_events(client, org, agent, app_engine):
    from sqlalchemy.exc import DBAPIError

    send(client, agent, [ev()])
    for sql in ("UPDATE mcp_events SET action = 'logged'", "DELETE FROM mcp_events"):
        with pytest.raises(DBAPIError, match="permission denied"):
            with app_engine.begin() as c:
                c.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": org[1]})
                c.execute(text(sql))


# ---------------------------------------------------------------- AI-005 / AI-006


def test_ai005_for_a_secret_sent_to_a_server_that_can_send_out(client, org, agent, admin_engine):
    send(
        client,
        agent,
        [
            ev(at=ago(hours=3), tool_name="fetch"),
            ev(
                at=ago(hours=1),
                action="redacted",
                tool_name="post",
                rules=(("aws-access-key-id", "high", 2),),
            ),
            ev(server="project", tool="claude-code", rules=(("github-token", "medium", 1),)),
            # No AI-005: a local server, a result, a message too large, an unknown server.
            ev(server="filesystem"),
            ev(direction="from_server"),
            ev(action="too_large", rules=()),
            ev(server="ghost"),
        ],
    )
    got = mcp_risks(client, org, agent)
    assert brief(got) == [
        ("AI-005", "high", "open", "claude-desktop/fetch", "aws-access-key-id"),
        ("AI-005", "medium", "open", "claude-code/project", "github-token"),
    ]
    fetch = next(r for r in got if r["subject"]["server"] == "fetch")
    assert fetch["title"] == RULES["AI-005"].title and fetch["fix"] == RULES["AI-005"].fix
    assert fetch["subject"] == {
        "kind": "server",
        "path": "claude-desktop/fetch",
        "tool_id": "claude-desktop",
        "server": "fetch",
    }
    e = fetch["evidence"]
    assert (e["events"], e["matches"]) == (2, 3)
    assert e["by_action"] == {"logged": 1, "redacted": 1}
    assert (e["tool_name"], e["action"]) == ("post", "redacted")
    assert e["tool_names"] == ["fetch", "post"]
    assert e["secret_severity"] == "high" and e["window_days"] == 30
    assert datetime.fromisoformat(e["first_event_at"]) < datetime.fromisoformat(e["last_event_at"])

    # Stored on the server accessor, with no asset.
    stored = rows(
        admin_engine,
        "SELECT rule_id, asset_id, accessor_id FROM findings WHERE rule_id = 'AI-005' "
        "AND organization_id = :o",
        o=org[1],
    )
    assert len(stored) == 2 and all(s["asset_id"] is None for s in stored)

    # The device list counts them with the other risks.
    owner, org_id = org
    listed = client.get(f"/v1/organizations/{org_id}/exposure/devices", headers=owner.headers)
    row = next(x for x in listed.json() if x["device_id"] == agent.device_id)
    assert row["open_risks"] == len(risks(client, org, agent))


def test_one_risk_per_server_and_secret_rule(client, org, agent):
    send(client, agent, [ev(), ev()])
    send(
        client,
        agent,
        [ev(), ev(rules=(("aws-access-key-id", "high", 1), ("slack-token", "low", 1)))],
    )
    got = mcp_risks(client, org, agent)
    assert brief(got) == [
        ("AI-005", "high", "open", "claude-desktop/fetch", "aws-access-key-id"),
        ("AI-005", "low", "open", "claude-desktop/fetch", "slack-token"),
    ]
    aws = next(r for r in got if r["evidence"]["secret_rule_id"] == "aws-access-key-id")
    assert aws["evidence"]["events"] == 4
    # A resend changes nothing.
    ids = {r["id"] for r in got}
    send(client, agent, [ev()])
    assert {r["id"] for r in mcp_risks(client, org, agent)} == ids


def test_ai006_for_a_blocked_secret_is_low(client, org, agent):
    send(client, agent, [ev(action="blocked"), ev(action="blocked", server="filesystem")])
    got = mcp_risks(client, org, agent)
    assert brief(got) == [
        ("AI-006", "low", "open", "claude-desktop/fetch", "aws-access-key-id"),
        ("AI-006", "low", "open", "claude-desktop/filesystem", "aws-access-key-id"),
    ]
    assert all(r["evidence"]["secret_severity"] == "high" for r in got)
    assert all(r["title"] == RULES["AI-006"].title for r in got)


def age_events(engine, device_id, days: int) -> None:
    with engine.begin() as c:
        c.execute(
            text(
                "UPDATE mcp_events SET at = now() - make_interval(days => :n) WHERE device_id = :d"
            ),
            {"n": days, "d": device_id},
        )


def test_risk_resolves_after_30_days_without_events_and_reopens(client, org, agent, admin_engine):
    send(client, agent, [ev(), ev(action="blocked")])
    before = {r["rule_id"]: r["id"] for r in mcp_risks(client, org, agent)}
    assert set(before) == {"AI-005", "AI-006"}

    age_events(admin_engine, agent.device_id, 29)
    send(client, agent)  # still inside the window
    assert {r["rule_id"] for r in mcp_risks(client, org, agent)} == {"AI-005", "AI-006"}

    age_events(admin_engine, agent.device_id, 31)
    send(client, agent)
    assert mcp_risks(client, org, agent) == []
    resolved = mcp_risks(client, org, agent, "resolved")
    assert {r["rule_id"]: r["id"] for r in resolved} == before
    assert all(r["status"] == "resolved" for r in resolved)

    # A new event brings the same risk row back.
    send(client, agent, [ev()])
    assert [r["id"] for r in mcp_risks(client, org, agent)] == [before["AI-005"]]


def test_a_quiet_proxy_resolves_at_the_next_scan(client, org, agent, admin_engine):
    send(client, agent, [ev()])
    age_events(admin_engine, agent.device_id, 31)
    scan(client, agent)
    assert mcp_risks(client, org, agent) == []
    assert len(mcp_risks(client, org, agent, "resolved")) == 1


def test_scan_rules_leave_mcp_risks_alone(client, org, agent):
    """A complete scan resolves the scan's own risks only (AI-001..AI-004)."""
    send(client, agent, [ev()])
    scan(client, agent, complete=True)
    scan(client, agent, findings=[], complete=True)
    assert len(mcp_risks(client, org, agent)) == 1


def test_ai005_follows_the_servers_egress(client, org, agent):
    send(client, agent, [ev()])
    tools = copy.deepcopy(DEFAULT_TOOLS)
    tools[0]["servers"][1]["egress"] = False  # fetch now local-only
    scan(client, agent, tools=tools)
    assert mcp_risks(client, org, agent) == []
    scan(client, agent)  # egress back
    assert len(mcp_risks(client, org, agent)) == 1


def test_events_before_the_server_was_scanned_count_later(client, org):
    owner, org_id = org
    fresh = enroll(client, owner, org_id)
    send(client, fresh, [ev()])  # no scan yet: no accessor, no risk
    assert mcp_risks(client, org, fresh) == []
    scan(client, fresh)
    assert len(mcp_risks(client, org, fresh)) == 1


def test_suppressed_mcp_risk_stays_suppressed(client, org, agent, admin_engine):
    send(client, agent, [ev()])
    with admin_engine.begin() as c:
        c.execute(text("UPDATE findings SET status = 'suppressed' WHERE rule_id = 'AI-005'"))
    send(client, agent, [ev()])
    age_events(admin_engine, agent.device_id, 31)
    send(client, agent, [ev()])
    statuses = rows(
        admin_engine,
        "SELECT status FROM findings WHERE rule_id = 'AI-005' AND organization_id = :o",
        o=org[1],
    )
    assert [s["status"] for s in statuses] == ["suppressed"]


def test_audit_counts_mcp_risks(client, org, agent):
    owner, org_id = org
    send(client, agent, [ev(), ev(action="blocked")])
    logs = client.get(f"/v1/organizations/{org_id}/audit-logs", headers=owner.headers).json()
    details = [a["details"] for a in logs if a["action"] == "device.mcp_events_uploaded"][0]
    assert details["risks"] == 2 and details["risks_by_rule"] == {"AI-005": 1, "AI-006": 1}


def test_no_value_or_text_is_stored_or_returned(client, org, agent, admin_engine):
    owner, org_id = org
    send(client, agent, [ev(), ev(action="blocked")])
    with admin_engine.connect() as c:
        for sql in (
            "SELECT row_to_json(e)::text FROM mcp_events e",
            "SELECT details::text FROM findings WHERE rule_id IN ('AI-005', 'AI-006')",
        ):
            for (body,) in c.execute(text(sql)).all():
                assert AKIA_LIKE not in body and "argument" not in body
    for path in (
        f"/v1/organizations/{org_id}/devices/{agent.device_id}/mcp-activity",
        f"/v1/organizations/{org_id}/mcp-activity",
        f"/v1/organizations/{org_id}/devices/{agent.device_id}/exposure?status=all",
    ):
        body = client.get(path, headers=owner.headers).text
        assert "fingerprint" not in body and AKIA_LIKE not in body


# ---------------------------------------------------------------- activity API


def test_device_activity(client, org, agent):
    send(
        client,
        agent,
        [
            ev(at=ago(hours=1)),
            ev(at=ago(hours=2), action="redacted"),
            ev(at=ago(hours=3), action="blocked"),
            ev(at=ago(days=10)),  # outside the 7 days
            ev(server="ghost", tool="cursor", at=ago(minutes=1)),
            ev(action="too_large", rules=(), at=ago(minutes=30)),
        ],
        wrapped=[("claude-desktop", "fetch")],
    )
    j = activity(client, org, agent)
    assert [(w["tool_id"], w["server_name"]) for w in j["wrapped_servers"]] == [
        ("claude-desktop", "fetch")
    ]
    servers = {(s["tool_id"], s["server_name"]): s for s in j["servers"]}
    assert sorted(servers) == [
        ("claude-code", "project"),
        ("claude-desktop", "fetch"),
        ("claude-desktop", "filesystem"),
        ("cursor", "ghost"),
    ]
    fetch = servers[("claude-desktop", "fetch")]
    assert fetch["wrapped"] is True and fetch["can_send_out"] is True
    assert fetch["accessor_id"] == j["wrapped_servers"][0]["accessor_id"]
    assert fetch["events_7d"] == {"logged": 1, "redacted": 1, "blocked": 1}
    assert fetch["last_event_at"] is not None
    ghost = servers[("cursor", "ghost")]
    assert ghost["accessor_id"] is None and ghost["can_send_out"] is None
    assert ghost["wrapped"] is False and ghost["events_7d"] == {
        "logged": 1,
        "redacted": 0,
        "blocked": 0,
    }
    quiet = servers[("claude-desktop", "filesystem")]
    assert quiet["events_7d"] == {"logged": 0, "redacted": 0, "blocked": 0}
    assert quiet["last_event_at"] is None and quiet["can_send_out"] is False

    recent = j["recent"]
    assert len(recent) == 6
    times = [datetime.fromisoformat(e["at"]) for e in recent]
    assert times == sorted(times, reverse=True)
    assert recent[0]["server_name"] == "ghost" and recent[0]["accessor_id"] is None
    assert set(recent[0]) == {
        "id",
        "at",
        "tool_id",
        "server_name",
        "accessor_id",
        "direction",
        "method",
        "tool_name",
        "action",
        "rules",
    }
    assert recent[1]["action"] == "too_large" and recent[1]["rules"] == []
    assert recent[2]["rules"] == [{"rule_id": "aws-access-key-id", "severity": "high", "count": 1}]


def test_recent_is_capped_at_50(client, org, agent):
    send(client, agent, [ev(at=ago(minutes=i)) for i in range(60)])
    j = activity(client, org, agent)
    assert len(j["recent"]) == 50
    assert j["servers"][1]["events_7d"]["logged"] == 60  # claude-desktop/fetch


def test_device_with_no_events(client, org, agent):
    j = activity(client, org, agent)
    assert j["wrapped_servers"] == [] and j["recent"] == []
    assert all(s["last_event_at"] is None for s in j["servers"])
    assert len(j["servers"]) == 3


def test_unknown_device_is_404(client, org):
    owner, org_id = org
    r = client.get(
        f"/v1/organizations/{org_id}/devices/{uuid.uuid4()}/mcp-activity", headers=owner.headers
    )
    assert r.status_code == 404


def test_organization_activity_lists_every_device(client, org, agent):
    owner, org_id = org
    quiet = enroll(client, owner, org_id)
    send(
        client,
        agent,
        [ev(), ev(action="redacted"), ev(action="blocked"), ev(at=ago(days=9))],
        wrapped=[("claude-desktop", "fetch"), ("claude-code", "project")],
    )
    r = client.get(f"/v1/organizations/{org_id}/mcp-activity", headers=owner.headers)
    assert r.status_code == 200, r.text
    by_id = {x["device_id"]: x for x in r.json()}
    assert set(by_id) == {agent.device_id, quiet.device_id}
    busy = by_id[agent.device_id]
    assert busy["wrapped_servers"] == 2
    assert busy["events_7d"] == {"logged": 1, "redacted": 1, "blocked": 1}
    assert busy["last_event_at"] is not None and busy["name"] == "test-mac"
    assert by_id[quiet.device_id]["events_7d"] == {"logged": 0, "redacted": 0, "blocked": 0}
    assert by_id[quiet.device_id]["wrapped_servers"] == 0
    assert by_id[quiet.device_id]["last_event_at"] is None
    assert r.json()[0]["device_id"] == agent.device_id  # most sent secrets first


def test_viewer_can_read_activity(client, org, agent, make_account):
    owner, org_id = org
    viewer = make_account("viewer")
    r = client.post(
        f"/v1/organizations/{org_id}/members",
        json={"email": viewer.email, "role": "viewer"},
        headers=owner.headers,
    )
    assert r.status_code == 201, r.text
    for path in (
        f"/v1/organizations/{org_id}/mcp-activity",
        f"/v1/organizations/{org_id}/devices/{agent.device_id}/mcp-activity",
    ):
        assert client.get(path, headers=viewer.headers).status_code == 200
