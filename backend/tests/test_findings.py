"""POST /v1/devices/findings: mapping onto the exposure model, idempotency, rescans,
complete=true resolution, tenant isolation, limits and error codes."""

import hashlib
import json
import uuid

import pytest
from sqlalchemy import text

from tests.test_devices import Agent, _new_token

HOME = "/Users/alice"


def fp(label: str) -> str:
    """A fingerprint-shaped value (64 hex). Never a secret: a hash of a test label."""
    return hashlib.sha256(label.encode()).hexdigest()


def batch(tools=None, findings=None, complete=False, batch_id=None) -> dict:
    return {
        "schema_version": 1,
        "batch_id": batch_id or str(uuid.uuid4()),
        "scan_started_at": "2026-12-29T10:00:00Z",
        "scan_finished_at": "2026-12-29T10:01:30Z",
        "tools": DEFAULT_TOOLS if tools is None else tools,
        "findings": DEFAULT_FINDINGS if findings is None else findings,
        "complete": complete,
    }


DEFAULT_TOOLS = [
    {
        "id": "claude-desktop",
        "name": "Claude Desktop",
        "config_path": f"{HOME}/Library/Application Support/Claude/claude_desktop_config.json",
        "servers": [
            {
                "name": "filesystem",
                "command": "npx",
                "egress": False,
                "reaches": [
                    {"path": f"{HOME}/projects", "write": True, "how": "mcp-filesystem-args"},
                    {"path": f"{HOME}/Documents", "write": False, "how": "mcp-filesystem-args"},
                ],
            },
            {"name": "fetch", "command": "uvx", "egress": True, "reaches": []},
        ],
    },
    {
        "id": "claude-code",
        "name": "Claude Code",
        "config_path": f"{HOME}/.claude.json",
        "servers": [
            {
                "name": "project",
                "command": "claude",
                "egress": True,
                "reaches": [
                    {
                        "path": f"{HOME}/projects/app",
                        "write": True,
                        "how": "claude-code-project",
                    }
                ],
            }
        ],
    },
]

DEFAULT_FINDINGS = [
    {
        "path": f"{HOME}/projects/app/.env",
        "line": 3,
        "rule_id": "generic-secret-assignment",
        "fingerprint": fp("one"),
        "severity": "high",
    },
    {
        "path": f"{HOME}/projects/notes/keys.txt",
        "line": 12,
        "rule_id": "aws-access-key-id",
        "fingerprint": fp("two"),
        "severity": "medium",
    },
]


@pytest.fixture
def org(client, make_account, make_org):
    owner = make_account("owner")
    return owner, make_org(owner, "Findings Co")["id"]


@pytest.fixture
def agent(client, org):
    owner, org_id = org
    a = Agent()
    assert a.enroll(client, _new_token(client, owner, org_id)).status_code == 201
    return a


def upload(client, agent: Agent, body, tok: str | None = None, **kw):
    content = body if isinstance(body, bytes | str) else json.dumps(body)
    return client.post(
        "/v1/devices/findings",
        content=content,
        headers={
            "Authorization": f"Bearer {tok or agent.token()}",
            "Content-Type": "application/json",
        },
        **kw,
    )


def rows(engine, sql: str, **params):
    with engine.connect() as c:
        return c.execute(text(sql), params).mappings().all()


def device_counts(engine, device_id: str) -> dict:
    q = {
        "accessors": "SELECT count(*) FROM accessors WHERE source_id = :d",
        "assets": "SELECT count(*) FROM assets WHERE source_id = :d",
        "edges": "SELECT count(*) FROM access_edges e JOIN accessors a ON a.id = e.accessor_id WHERE a.source_id = :d",
        # Secret findings only; risk findings (AI-*) are tested in test_ai_rules.py.
        "findings": "SELECT count(*) FROM findings f JOIN assets a ON a.id = f.asset_id WHERE a.source_id = :d AND f.rule_id NOT LIKE 'AI-%%'",
        "batches": "SELECT count(*) FROM device_upload_batches WHERE device_id = :d",
    }
    with engine.connect() as c:
        return {k: c.execute(text(v), {"d": device_id}).scalar() for k, v in q.items()}


# ---------------------------------------------------------------- happy path


def test_upload_maps_tools_folders_edges_and_findings(client, org, agent, admin_engine):
    owner, org_id = org
    body = batch()
    r = upload(client, agent, body)
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["status"] == "accepted" and j["batch_id"] == body["batch_id"]
    assert j["counts"] == {
        "tools": 2,
        "mcp_servers": 3,
        "folders": 3,
        "access_edges": 3,
        "files": 2,
        "findings": 2,
        "resolved_findings": 0,
        "resolved_access_edges": 0,
        "not_observed_assets": 0,
    }

    d = agent.device_id
    accessors = rows(
        admin_engine,
        "SELECT accessor_type, name, product, external_key, organization_id::text AS org "
        "FROM accessors WHERE source_id = :d ORDER BY external_key",
        d=d,
    )
    assert {a["org"] for a in accessors} == {org_id}
    assert [(a["accessor_type"], a["external_key"]) for a in accessors] == [
        ("ai_tool", f"device:{d}:claude-code"),
        ("mcp_server", f"device:{d}:claude-code/mcp/project"),
        ("ai_tool", f"device:{d}:claude-desktop"),
        ("mcp_server", f"device:{d}:claude-desktop/mcp/fetch"),
        ("mcp_server", f"device:{d}:claude-desktop/mcp/filesystem"),
    ]

    assets = {
        a["display_path"]: a
        for a in rows(
            admin_engine,
            "SELECT id, asset_type, display_path, external_key, parent_asset_id, state "
            "FROM assets WHERE source_id = :d",
            d=d,
        )
    }
    folder = assets[f"{HOME}/projects"]
    assert folder["asset_type"] == "folder" and folder["state"] == "active"
    assert len(folder["external_key"]) == 64 and HOME not in folder["external_key"]
    # Each file hangs under the deepest reached folder above it.
    env = assets[f"{HOME}/projects/app/.env"]
    assert env["asset_type"] == "file"
    assert env["parent_asset_id"] == assets[f"{HOME}/projects/app"]["id"]
    assert assets[f"{HOME}/projects/notes/keys.txt"]["parent_asset_id"] == folder["id"]

    edges = rows(
        admin_engine,
        "SELECT a.name AS server, s.display_path AS path, e.can_read, e.can_write, "
        "e.can_send_out, e.evidence_kind, e.evidence, e.confidence, e.resolved_at "
        "FROM access_edges e JOIN accessors a ON a.id = e.accessor_id "
        "JOIN assets s ON s.id = e.asset_id WHERE a.source_id = :d ORDER BY path",
        d=d,
    )
    assert [(e["server"], e["path"], e["can_write"], e["can_send_out"]) for e in edges] == [
        ("filesystem", f"{HOME}/Documents", False, False),
        ("filesystem", f"{HOME}/projects", True, False),
        ("project", f"{HOME}/projects/app", True, True),
    ]
    e = edges[1]
    assert e["can_read"] and e["confidence"] == "observed" and e["resolved_at"] is None
    assert e["evidence_kind"] == "mcp-filesystem-args"
    assert e["evidence"]["how"] == "mcp-filesystem-args"
    assert e["evidence"]["config_path"] == DEFAULT_TOOLS[0]["config_path"]

    findings = rows(
        admin_engine,
        "SELECT f.rule_id, f.severity, f.status, f.details, f.rule_version, s.display_path "
        "FROM findings f JOIN assets s ON s.id = f.asset_id WHERE s.source_id = :d "
        "AND f.rule_id NOT LIKE 'AI-%%' ORDER BY f.rule_id",
        d=d,
    )
    assert [(f["rule_id"], f["severity"], f["status"]) for f in findings] == [
        ("aws-access-key-id", "medium", "open"),
        ("generic-secret-assignment", "high", "open"),
    ]
    assert findings[1]["details"] == {"fingerprint": fp("one"), "line": 3}

    # Audit: one event, counts only (no paths or fingerprints).
    logs = client.get(f"/v1/organizations/{org_id}/audit-logs", headers=owner.headers).json()
    events = [a for a in logs if a["action"] == "device.findings_uploaded"]
    assert len(events) == 1
    dumped = json.dumps(events[0])
    assert HOME not in dumped and fp("one") not in dumped
    assert events[0]["details"]["findings"] == 2


def test_resending_a_batch_is_a_no_op(client, org, agent, admin_engine):
    owner, org_id = org
    body = batch()
    first = upload(client, agent, body)
    assert first.json()["status"] == "accepted"
    before = device_counts(admin_engine, agent.device_id)

    # Even with different content, the same batch id changes nothing.
    again = upload(client, agent, {**body, "findings": [], "complete": True})
    assert again.status_code == 200
    assert again.json()["status"] == "duplicate"
    assert again.json()["counts"] == first.json()["counts"]
    assert device_counts(admin_engine, agent.device_id) == before
    logs = client.get(f"/v1/organizations/{org_id}/audit-logs", headers=owner.headers).json()
    assert sum(a["action"] == "device.findings_uploaded" for a in logs) == 1


def test_rescan_updates_last_seen_instead_of_duplicating(client, agent, admin_engine):
    assert upload(client, agent, batch()).json()["status"] == "accepted"
    before = device_counts(admin_engine, agent.device_id)
    with admin_engine.begin() as c:
        for t in ("assets", "accessors"):
            c.execute(
                text(
                    f"UPDATE {t} SET first_seen_at = now() - interval '2 days', "  # noqa: S608
                    "last_seen_at = now() - interval '1 day' WHERE source_id = :d"
                ),
                {"d": agent.device_id},
            )
        c.execute(
            text(
                "UPDATE findings SET first_seen_at = now() - interval '2 days', "
                "last_seen_at = now() - interval '1 day'"
            )
        )

    moved = [dict(f, line=40) if f["fingerprint"] == fp("one") else f for f in DEFAULT_FINDINGS]
    r = upload(client, agent, batch(findings=moved))
    assert r.json()["status"] == "accepted"
    after = device_counts(admin_engine, agent.device_id)
    assert {k: v for k, v in after.items() if k != "batches"} == {
        k: v for k, v in before.items() if k != "batches"
    }
    assert after["batches"] == 2

    stale = rows(
        admin_engine,
        "SELECT count(*) AS n FROM assets WHERE source_id = :d "
        "AND (last_seen_at < now() - interval '1 hour' OR first_seen_at > now() - interval '1 day')",
        d=agent.device_id,
    )
    assert stale[0]["n"] == 0
    f = rows(
        admin_engine,
        "SELECT f.details, f.first_seen_at < now() - interval '1 day' AS old_first, "
        "f.last_seen_at > now() - interval '1 hour' AS fresh_last "
        "FROM findings f JOIN assets s ON s.id = f.asset_id "
        "WHERE s.source_id = :d AND f.rule_id = 'generic-secret-assignment'",
        d=agent.device_id,
    )[0]
    assert f["details"]["line"] == 40 and f["old_first"] and f["fresh_last"]


def test_complete_batch_resolves_what_is_missing(client, agent, admin_engine):
    assert upload(client, agent, batch()).status_code == 200

    # A partial batch never resolves anything.
    r = upload(client, agent, batch(tools=[], findings=[], complete=False))
    assert r.json()["counts"]["resolved_findings"] == 0
    assert r.json()["counts"]["resolved_access_edges"] == 0

    # A complete batch without Documents and without the AWS finding resolves those.
    tools = json.loads(json.dumps(DEFAULT_TOOLS))
    tools[0]["servers"][0]["reaches"] = tools[0]["servers"][0]["reaches"][:1]
    r = upload(client, agent, batch(tools=tools, findings=DEFAULT_FINDINGS[:1], complete=True))
    c = r.json()["counts"]
    assert (c["resolved_findings"], c["resolved_access_edges"]) == (1, 1)
    assert c["not_observed_assets"] == 2  # the Documents folder and keys.txt

    status = {
        f["rule_id"]: (f["status"], f["resolved_at"] is not None)
        for f in rows(
            admin_engine,
            "SELECT f.rule_id, f.status, f.resolved_at FROM findings f "
            "JOIN assets s ON s.id = f.asset_id WHERE s.source_id = :d "
            "AND f.rule_id NOT LIKE 'AI-%%'",
            d=agent.device_id,
        )
    }
    assert status == {
        "generic-secret-assignment": ("open", False),
        "aws-access-key-id": ("resolved", True),
    }
    resolved_edges = rows(
        admin_engine,
        "SELECT s.display_path FROM access_edges e JOIN assets s ON s.id = e.asset_id "
        "WHERE s.source_id = :d AND e.resolved_at IS NOT NULL",
        d=agent.device_id,
    )
    assert [e["display_path"] for e in resolved_edges] == [f"{HOME}/Documents"]

    # Seen again later: the finding reopens and the edge is current again.
    r = upload(client, agent, batch())
    assert r.json()["status"] == "accepted"
    open_count = rows(
        admin_engine,
        "SELECT count(*) AS n FROM findings f JOIN assets s ON s.id = f.asset_id "
        "WHERE s.source_id = :d AND f.status = 'open' AND f.resolved_at IS NULL "
        "AND f.rule_id NOT LIKE 'AI-%%'",
        d=agent.device_id,
    )
    assert open_count[0]["n"] == 2
    still_resolved = rows(
        admin_engine,
        "SELECT count(*) AS n FROM access_edges e JOIN accessors a ON a.id = e.accessor_id "
        "WHERE a.source_id = :d AND e.resolved_at IS NOT NULL",
        d=agent.device_id,
    )
    assert still_resolved[0]["n"] == 0


def test_suppressed_findings_stay_suppressed(client, agent, admin_engine):
    upload(client, agent, batch())
    with admin_engine.begin() as c:
        c.execute(
            text(
                "UPDATE findings SET status = 'suppressed' WHERE asset_id IN "
                "(SELECT id FROM assets WHERE source_id = :d)"
            ),
            {"d": agent.device_id},
        )
    upload(client, agent, batch(findings=[], complete=True))
    upload(client, agent, batch())
    statuses = rows(
        admin_engine,
        "SELECT DISTINCT f.status FROM findings f JOIN assets s ON s.id = f.asset_id "
        "WHERE s.source_id = :d AND f.rule_id NOT LIKE 'AI-%%'",
        d=agent.device_id,
    )
    assert [s["status"] for s in statuses] == ["suppressed"]


# ---------------------------------------------------------------- tenants and devices


def test_tenants_and_devices_stay_apart(
    client, org, agent, make_account, make_org, admin_engine, app_engine
):
    owner, org_a = org
    mallory = make_account("mallory")
    org_b = make_org(mallory, "Other Co")["id"]
    agent_b = Agent()
    agent_b.enroll(client, _new_token(client, mallory, org_b))
    sibling = Agent()  # a second device in org A with the very same paths
    sibling.enroll(client, _new_token(client, owner, org_a))

    for a in (agent, agent_b, sibling):
        assert upload(client, a, batch()).json()["status"] == "accepted"
    # Each device got its own rows; nothing was merged across devices or tenants.
    for a in (agent, agent_b, sibling):
        assert device_counts(admin_engine, a.device_id) == {
            "accessors": 5,
            "assets": 5,
            "edges": 3,
            "findings": 2,
            "batches": 1,
        }

    # Org B's complete=true resolves only org B's rows.
    upload(client, agent_b, batch(tools=[], findings=[], complete=True))
    open_a = rows(
        admin_engine,
        "SELECT count(*) AS n FROM findings WHERE organization_id = :o AND status = 'open' "
        "AND rule_id NOT LIKE 'AI-%%'",
        o=org_a,
    )
    assert open_a[0]["n"] == 4

    # Through RLS, org B sees only its own rows and org A sees none of B's.
    def count(org_id, table):
        with app_engine.begin() as c:
            c.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": org_id})
            sql = f"SELECT count(*), count(*) FILTER (WHERE organization_id <> :o) FROM {table}"  # noqa: S608
            return c.execute(text(sql), {"o": org_id}).one()

    for table in ("accessors", "assets", "access_edges", "findings", "device_upload_batches"):
        total_b, foreign_b = count(org_b, table)
        total_a, foreign_a = count(org_a, table)
        assert foreign_a == 0 and foreign_b == 0
        assert total_b > 0 and total_a > 0


def test_revoked_device_cannot_upload(client, org, agent):
    owner, org_id = org
    r = client.post(
        f"/v1/organizations/{org_id}/devices/{agent.device_id}/revoke", headers=owner.headers
    )
    assert r.status_code == 200
    assert upload(client, agent, batch()).status_code == 401


def test_upload_needs_a_device_token(client, org, agent, make_account):
    owner, _ = org
    r = client.post("/v1/devices/findings", json=batch())
    assert r.status_code == 401
    # A user token is not a device token.
    r = client.post("/v1/devices/findings", json=batch(), headers=owner.headers)
    assert r.status_code == 401


# ---------------------------------------------------------------- limits and validation


def test_body_over_two_mib_is_refused(client, agent):
    big = json.dumps(batch(tools=[], findings=[])).encode()[:-1] + b', "pad": "'
    big += b"a" * (2 * 1024 * 1024) + b'"}'
    assert upload(client, agent, big).status_code == 413

    # Also when the client streams it without a Content-Length.
    def chunks():
        for i in range(0, len(big), 65536):
            yield big[i : i + 65536]

    r = client.post(
        "/v1/devices/findings",
        content=chunks(),
        headers={"Authorization": f"Bearer {agent.token()}"},
    )
    assert r.status_code == 413


def _finding(**over) -> dict:
    return {**DEFAULT_FINDINGS[0], **over}


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(lambda: batch(findings=[_finding(fingerprint="ab" * 31)]), id="short-fp"),
        pytest.param(lambda: batch(findings=[_finding(fingerprint="G" * 64)]), id="non-hex-fp"),
        pytest.param(
            lambda: batch(findings=[_finding(fingerprint=fp("x").upper())]), id="upper-fp"
        ),
        pytest.param(
            # A secret-like value where only a fingerprint is allowed.
            lambda: batch(findings=[_finding(fingerprint="sk_" + "live_" + "Q" * 40)]),
            id="value-as-fp",
        ),
        pytest.param(lambda: batch(findings=[_finding(value="x")]), id="extra-field"),
        pytest.param(lambda: batch(findings=[_finding(line="3")]), id="string-line"),
        pytest.param(lambda: batch(findings=[_finding(line=0)]), id="line-zero"),
        pytest.param(lambda: batch(findings=[_finding(path="relative/.env")]), id="rel-path"),
        pytest.param(lambda: batch(findings=[_finding(path="/a\x00b")]), id="nul-in-path"),
        pytest.param(lambda: batch(findings=[_finding(rule_id="r" * 65)]), id="long-rule"),
        pytest.param(lambda: batch(findings=[_finding(severity="critical")]), id="severity"),
        pytest.param(lambda: batch(findings=[_finding()] * 5001), id="5001-findings"),
        pytest.param(
            lambda: batch(tools=[{**DEFAULT_TOOLS[1], "servers": []}] * 201), id="201-tools"
        ),
        pytest.param(lambda: {**batch(), "schema_version": 3}, id="schema-version"),
        pytest.param(lambda: {**batch(), "batch_id": "not-a-uuid"}, id="batch-id"),
        pytest.param(lambda: {**batch(), "complete": "yes"}, id="complete-string"),
        pytest.param(
            lambda: {**batch(), "scan_started_at": "2026-12-29T10:00:00"}, id="naive-time"
        ),
        pytest.param(
            lambda: {**batch(), "scan_finished_at": "2026-12-29T09:00:00Z"}, id="finish-first"
        ),
        pytest.param(lambda: batch(tools=[{**DEFAULT_TOOLS[1], "id": "Bad Id"}]), id="tool-id"),
        pytest.param(
            lambda: batch(
                tools=[
                    {
                        **DEFAULT_TOOLS[1],
                        "servers": [{**DEFAULT_TOOLS[1]["servers"][0], "env": {"K": "v"}}],
                    }
                ]
            ),
            id="server-env",
        ),
    ],
)
def test_invalid_bodies_get_422_without_echo(client, agent, admin_engine, body):
    b = body()
    r = upload(client, agent, b)
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "validation_error"
    assert "sk_live" not in r.text and HOME not in r.text
    assert device_counts(admin_engine, agent.device_id)["batches"] == 0


def test_malformed_json_gets_422(client, agent):
    assert upload(client, agent, b"{not json").status_code == 422


def test_uploads_are_rate_limited_per_device(client, agent, monkeypatch):
    import redis

    from app.config import get_settings
    from app.devices import findings_router

    r = redis.Redis.from_url(get_settings().redis_url)
    monkeypatch.setattr(findings_router, "FINDINGS_UPLOADS_PER_MINUTE", 2)
    try:
        codes = [upload(client, agent, batch(tools=[], findings=[])).status_code for _ in range(3)]
        assert codes == [200, 200, 429]
    finally:
        for k in r.scan_iter("ratelimit:device-findings:*"):
            r.delete(k)


def test_concurrent_resends_apply_once(client, agent, admin_engine):
    from concurrent.futures import ThreadPoolExecutor

    body = batch()
    tokens = [agent.token() for _ in range(4)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda t: upload(client, agent, body, tok=t), tokens))
    assert all(r.status_code == 200 for r in results), [r.text for r in results]
    assert sorted(r.json()["status"] for r in results) == ["accepted"] + ["duplicate"] * 3
    assert len({json.dumps(r.json()["counts"], sort_keys=True) for r in results}) == 1
    assert device_counts(admin_engine, agent.device_id)["batches"] == 1
