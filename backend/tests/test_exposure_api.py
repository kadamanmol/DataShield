"""Exposure read API: GET /v1/organizations/{org}/exposure/devices and
GET /v1/organizations/{org}/devices/{device}/exposure. Data goes in through the real upload
endpoint with a fake agent, then is read back as the dashboard would."""

import copy
from datetime import datetime

import pytest
from sqlalchemy import event

from tests.test_devices import Agent, _new_token
from tests.test_findings import DEFAULT_FINDINGS, DEFAULT_TOOLS, HOME, batch, fp, upload


@pytest.fixture
def org(client, make_account, make_org):
    owner = make_account("owner")
    return owner, make_org(owner, "Exposure Co")["id"]


def enroll(client, owner, org_id, name: str = "test-mac") -> Agent:
    a = Agent()
    r = client.post("/v1/devices/enroll", json=a.body(_new_token(client, owner, org_id), name=name))
    assert r.status_code == 201, r.text
    j = r.json()
    a.device_id, a.credential_id, a.organization_id = (
        j["device_id"],
        j["credential_id"],
        j["organization_id"],
    )
    return a


@pytest.fixture
def agent(client, org):
    owner, org_id = org
    return enroll(client, owner, org_id)


def send(client, agent, **kw):
    r = upload(client, agent, batch(**kw))
    assert r.status_code == 200, r.text
    return r.json()


def exposure(client, account, org_id, device_id, **params):
    return client.get(
        f"/v1/organizations/{org_id}/devices/{device_id}/exposure",
        headers=account.headers,
        params=params,
    )


def listing(client, account, org_id):
    return client.get(f"/v1/organizations/{org_id}/exposure/devices", headers=account.headers)


def finding(path, line, rule, label, severity):
    return {
        "path": path,
        "line": line,
        "rule_id": rule,
        "fingerprint": fp(label),
        "severity": severity,
    }


EXTRA_FINDINGS = [
    finding(f"{HOME}/projects/app/.env", 1, "aws-access-key-id", "three", "high"),
    finding(f"{HOME}/Documents/old.txt", 7, "generic-secret-assignment", "four", "low"),
]


def tools_with_builtin():
    tools = copy.deepcopy(DEFAULT_TOOLS)
    tools[1]["servers"].append(
        {
            "name": "(built-in)",
            "command": "claude",
            "egress": True,
            "reaches": [{"path": f"{HOME}/projects/app", "write": False, "how": "cwd"}],
        }
    )
    return tools


# ---------------------------------------------------------------- one device


def test_device_exposure_shape_and_sorting(client, org, agent):
    owner, org_id = org
    send(client, agent, tools=tools_with_builtin(), findings=DEFAULT_FINDINGS + EXTRA_FINDINGS)
    r = exposure(client, owner, org_id, agent.device_id)
    assert r.status_code == 200, r.text
    j = r.json()

    assert set(j) == {"device", "summary", "tools", "findings", "risks", "ai_checks"}
    assert j["ai_checks"] is None  # a version 1 upload says nothing about AI checks
    dev = j["device"]
    assert set(dev) == {"id", "name", "platform", "status", "last_seen_at", "last_upload_at"}
    assert (dev["id"], dev["name"], dev["platform"], dev["status"]) == (
        agent.device_id,
        "test-mac",
        "macos",
        "active",
    )
    for ts in (dev["last_seen_at"], dev["last_upload_at"]):
        assert datetime.fromisoformat(ts).utcoffset() is not None

    # Secret counts stay secrets only; risks (AI-*) are counted on their own.
    assert j["summary"] == {
        "tools": 2,
        "folders": 3,
        "open_findings": 4,
        "by_severity": {"high": 2, "medium": 1, "low": 1},
        "open_risks": 4,
        "risks_by_severity": {"high": 4, "medium": 0, "low": 0},
    }
    # The low finding in ~/Documents/old.txt raises no risk: only medium and high ones do.
    assert [(x["rule_id"], x["severity"], x["subject"]["path"]) for x in j["risks"]] == [
        ("AI-003", "high", f"{HOME}/projects"),
        ("AI-003", "high", f"{HOME}/projects/app"),
        ("AI-004", "high", f"{HOME}/projects/app/.env"),
        ("AI-004", "high", f"{HOME}/projects/notes/keys.txt"),
    ]

    assert j["tools"] == [
        {
            "tool_id": "claude-code",
            "name": "Claude Code",
            "egress": True,
            "servers": [
                {
                    "name": "(built-in)",
                    "egress": True,
                    "reaches": [
                        {
                            "folder_path": f"{HOME}/projects/app",
                            "write": False,
                            "how": "cwd",
                            "open_findings": 2,
                        }
                    ],
                },
                {
                    "name": "project",
                    "egress": True,
                    "reaches": [
                        {
                            "folder_path": f"{HOME}/projects/app",
                            "write": True,
                            "how": "claude-code-project",
                            "open_findings": 2,
                        }
                    ],
                },
            ],
        },
        {
            "tool_id": "claude-desktop",
            "name": "Claude Desktop",
            # fetch reaches no folder but can send data out, so the whole tool can.
            "egress": True,
            "servers": [
                {"name": "fetch", "egress": True, "reaches": []},
                {
                    "name": "filesystem",
                    "egress": False,
                    "reaches": [
                        {
                            "folder_path": f"{HOME}/Documents",
                            "write": False,
                            "how": "mcp-filesystem-args",
                            "open_findings": 1,
                        },
                        {
                            "folder_path": f"{HOME}/projects",
                            "write": True,
                            "how": "mcp-filesystem-args",
                            "open_findings": 3,
                        },
                    ],
                },
            ],
        },
    ]

    f = j["findings"]
    assert [(x["severity"], x["path"], x["line"]) for x in f] == [
        ("high", f"{HOME}/projects/app/.env", 1),
        ("high", f"{HOME}/projects/app/.env", 3),
        ("medium", f"{HOME}/projects/notes/keys.txt", 12),
        ("low", f"{HOME}/Documents/old.txt", 7),
    ]
    first = f[0]
    assert set(first) == {
        "id",
        "rule_id",
        "severity",
        "path",
        "line",
        "folder_path",
        "status",
        "ai_note",
        "first_seen_at",
        "last_seen_at",
        "reachable_by",
        "remediation_state",
    }
    assert first["remediation_state"] is None
    assert first["rule_id"] == "aws-access-key-id" and first["status"] == "open"
    assert datetime.fromisoformat(first["first_seen_at"]).utcoffset() is not None
    assert [x["folder_path"] for x in f] == [
        f"{HOME}/projects/app",
        f"{HOME}/projects/app",
        f"{HOME}/projects",
        f"{HOME}/Documents",
    ]
    # The .env file is reachable through its own folder and through the ancestor folder.
    assert first["reachable_by"] == [
        {
            "tool_id": "claude-code",
            "server": "(built-in)",
            "write": False,
            "egress": True,
            "tool_egress": True,
        },
        {
            "tool_id": "claude-code",
            "server": "project",
            "write": True,
            "egress": True,
            "tool_egress": True,
        },
        # filesystem itself is local, but Claude Desktop can send the file out through fetch.
        {
            "tool_id": "claude-desktop",
            "server": "filesystem",
            "write": True,
            "egress": False,
            "tool_egress": True,
        },
    ]
    assert f[2]["reachable_by"] == [
        {
            "tool_id": "claude-desktop",
            "server": "filesystem",
            "write": True,
            "egress": False,
            "tool_egress": True,
        }
    ]
    assert f[3]["reachable_by"] == [
        {
            "tool_id": "claude-desktop",
            "server": "filesystem",
            "write": False,
            "egress": False,
            "tool_egress": True,
        }
    ]


def test_finding_outside_every_reached_folder(client, org, agent):
    owner, org_id = org
    send(
        client,
        agent,
        findings=[
            finding("/Users/alice/Downloads/loose.env", 2, "generic-secret-assignment", "x", "low")
        ],
    )
    f = exposure(client, owner, org_id, agent.device_id).json()["findings"]
    assert len(f) == 1
    assert f[0]["folder_path"] is None and f[0]["reachable_by"] == []


def test_status_filter_and_resolved_items_hidden(client, org, agent):
    owner, org_id = org
    send(client, agent, complete=True)
    # Second complete scan: keys.txt gone, Documents no longer reached, fetch server removed.
    tools = copy.deepcopy(DEFAULT_TOOLS)
    fs = tools[0]["servers"][0]
    fs["reaches"] = [r for r in fs["reaches"] if not r["path"].endswith("/Documents")]
    tools[0]["servers"] = [fs]
    send(client, agent, tools=tools, findings=DEFAULT_FINDINGS[:1], complete=True)

    default = exposure(client, owner, org_id, agent.device_id).json()
    assert [x["path"] for x in default["findings"]] == [f"{HOME}/projects/app/.env"]
    assert default["summary"] == {
        "tools": 2,
        "folders": 2,
        "open_findings": 1,
        "by_severity": {"high": 1, "medium": 0, "low": 0},
        "open_risks": 3,
        "risks_by_severity": {"high": 3, "medium": 0, "low": 0},
    }
    desktop = next(t for t in default["tools"] if t["tool_id"] == "claude-desktop")
    assert [s["name"] for s in desktop["servers"]] == ["filesystem"]
    assert [r["folder_path"] for r in desktop["servers"][0]["reaches"]] == [f"{HOME}/projects"]

    resolved = exposure(client, owner, org_id, agent.device_id, status="resolved").json()
    assert [(x["path"], x["status"]) for x in resolved["findings"]] == [
        (f"{HOME}/projects/notes/keys.txt", "resolved")
    ]
    # fetch is gone, so Claude Desktop can no longer send the file out.
    assert resolved["findings"][0]["reachable_by"] == [
        {
            "tool_id": "claude-desktop",
            "server": "filesystem",
            "write": True,
            "egress": False,
            "tool_egress": False,
        }
    ]
    assert resolved["summary"] == default["summary"]  # the filter applies to the list only
    assert resolved["tools"] == default["tools"]

    every = exposure(client, owner, org_id, agent.device_id, status="all").json()
    assert [x["status"] for x in every["findings"]] == ["open", "resolved"]
    # The same filter applies to risks: keys.txt is gone, so its risk is resolved.
    assert [(x["rule_id"], x["status"]) for x in resolved["risks"]] == [("AI-004", "resolved")]
    assert all(x["status"] == "open" for x in default["risks"]) and len(default["risks"]) == 3
    assert len(every["risks"]) == 4

    assert exposure(client, owner, org_id, agent.device_id, status="bogus").status_code == 422


def test_device_with_no_upload_is_empty(client, org, agent):
    owner, org_id = org
    j = exposure(client, owner, org_id, agent.device_id).json()
    assert j["device"]["last_upload_at"] is None
    assert j["summary"] == {
        "tools": 0,
        "folders": 0,
        "open_findings": 0,
        "by_severity": {"high": 0, "medium": 0, "low": 0},
        "open_risks": 0,
        "risks_by_severity": {"high": 0, "medium": 0, "low": 0},
    }
    assert j["tools"] == [] and j["findings"] == [] and j["risks"] == []
    row = listing(client, owner, org_id).json()[0]
    assert row["last_upload_at"] is None
    assert (row["tools"], row["folders"], row["open_findings"]) == (0, 0, 0)


def test_unknown_device_is_404(client, org):
    owner, org_id = org
    r = exposure(client, owner, org_id, "00000000-0000-4000-8000-000000000000")
    assert r.status_code == 404


# ---------------------------------------------------------------- list of devices


def test_device_list_counts_and_sorting(client, org, agent):
    owner, org_id = org
    send(client, agent, findings=DEFAULT_FINDINGS + EXTRA_FINDINGS)  # 2 high
    quiet = enroll(client, owner, org_id, name="aaa-quiet")  # no upload
    one_high = enroll(client, owner, org_id, name="zzz-one-high")
    send(client, one_high, findings=DEFAULT_FINDINGS)  # 1 high

    r = listing(client, owner, org_id)
    assert r.status_code == 200, r.text
    rows = r.json()
    assert [x["device_id"] for x in rows] == [agent.device_id, one_high.device_id, quiet.device_id]
    top = rows[0]
    assert set(top) == {
        "device_id",
        "name",
        "platform",
        "status",
        "last_seen_at",
        "last_upload_at",
        "tools",
        "folders",
        "open_findings",
        "by_severity",
        "open_risks",
        "risks_by_severity",
    }
    assert (top["name"], top["platform"], top["status"]) == ("test-mac", "macos", "active")
    # Both have 4 open high risks; the tie goes to open high secret findings (2 vs 1).
    assert (top["open_risks"], top["risks_by_severity"]) == (
        4,
        {"high": 4, "medium": 0, "low": 0},
    )
    assert rows[1]["risks_by_severity"] == {"high": 4, "medium": 0, "low": 0}
    assert rows[2]["open_risks"] == 0
    assert (top["tools"], top["folders"], top["open_findings"]) == (2, 3, 4)
    assert top["by_severity"] == {"high": 2, "medium": 1, "low": 1}
    assert datetime.fromisoformat(top["last_upload_at"]).utcoffset() is not None
    assert rows[1]["by_severity"] == {"high": 1, "medium": 1, "low": 0}
    assert rows[2]["last_upload_at"] is None and rows[2]["open_findings"] == 0


def test_list_counts_follow_complete_scans(client, org, agent):
    owner, org_id = org
    send(client, agent, complete=True)
    only_code = [t for t in DEFAULT_TOOLS if t["id"] == "claude-code"]
    send(client, agent, tools=only_code, findings=DEFAULT_FINDINGS[:1], complete=True)
    row = listing(client, owner, org_id).json()[0]
    assert (row["tools"], row["folders"], row["open_findings"]) == (1, 1, 1)
    detail = exposure(client, owner, org_id, agent.device_id).json()
    assert [t["tool_id"] for t in detail["tools"]] == ["claude-code"]
    assert detail["summary"]["tools"] == 1 and detail["summary"]["folders"] == 1


def test_revoked_device_is_listed_as_revoked(client, org, agent):
    owner, org_id = org
    send(client, agent)
    r = client.post(
        f"/v1/organizations/{org_id}/devices/{agent.device_id}/revoke", headers=owner.headers
    )
    assert r.status_code == 200, r.text
    row = listing(client, owner, org_id).json()[0]
    assert row["status"] == "revoked" and row["open_findings"] == 2
    detail = exposure(client, owner, org_id, agent.device_id).json()
    assert detail["device"]["status"] == "revoked"
    assert len(detail["findings"]) == 2


# ---------------------------------------------------------------- access and secrecy


def test_viewer_can_read(client, org, agent, make_account):
    owner, org_id = org
    send(client, agent)
    viewer = make_account("viewer")
    r = client.post(
        f"/v1/organizations/{org_id}/members",
        json={"email": viewer.email, "role": "viewer"},
        headers=owner.headers,
    )
    assert r.status_code == 201, r.text
    assert listing(client, viewer, org_id).status_code == 200
    assert listing(client, viewer, org_id).json()[0]["open_findings"] == 2
    r = exposure(client, viewer, org_id, agent.device_id)
    assert r.status_code == 200 and len(r.json()["findings"]) == 2


def test_tenant_isolation(client, org, agent, make_account, make_org):
    owner, org_id = org
    send(client, agent)
    other = make_account("other")
    other_org = make_org(other, "Other Co")["id"]

    # Org B asks for org A's device through its own org: not found, and its list is empty.
    assert exposure(client, other, other_org, agent.device_id).status_code == 404
    assert listing(client, other, other_org).json() == []
    # Not a member of org A at all: the organization itself is not found.
    assert exposure(client, other, org_id, agent.device_id).status_code == 404
    assert listing(client, other, org_id).status_code == 404
    # No token at all.
    assert client.get(f"/v1/organizations/{org_id}/exposure/devices").status_code == 401


def test_fingerprints_never_leave(client, org, agent):
    owner, org_id = org
    send(client, agent, findings=DEFAULT_FINDINGS + EXTRA_FINDINGS)
    bodies = [listing(client, owner, org_id).text] + [
        exposure(client, owner, org_id, agent.device_id, status=s).text
        for s in ("open", "resolved", "all")
    ]
    for text in bodies:
        assert "fingerprint" not in text
        for label in ("one", "two", "three", "four"):
            assert fp(label) not in text


def test_query_count_does_not_grow_with_data(client, org, agent, app_engine):
    owner, org_id = org
    statements: list[str] = []

    def count(conn, cursor, statement, *args):
        statements.append(statement)

    def measure(path: str) -> int:
        statements.clear()
        event.listen(app_engine, "before_cursor_execute", count)
        try:
            assert client.get(path, headers=owner.headers).status_code == 200
        finally:
            event.remove(app_engine, "before_cursor_execute", count)
        return len(statements)

    detail = f"/v1/organizations/{org_id}/devices/{agent.device_id}/exposure?status=all"
    summary = f"/v1/organizations/{org_id}/exposure/devices"
    send(client, agent, findings=DEFAULT_FINDINGS[:1])
    small = (measure(detail), measure(summary))

    many = [
        finding(
            f"{HOME}/projects/app/f{i}.env", i + 1, "generic-secret-assignment", f"m{i}", "medium"
        )
        for i in range(60)
    ]
    send(client, agent, findings=many)
    for _ in range(3):
        enroll(client, owner, org_id, name="extra")
    assert (measure(detail), measure(summary)) == small
    # 11: one constant query for the fix states (remediation_state) on each row.
    assert small[0] <= 11 and small[1] <= 11


def test_local_only_tool_has_no_egress(client, org, agent):
    """A tool whose servers are all local can't send a reached file out."""
    owner, org_id = org
    tools = copy.deepcopy(DEFAULT_TOOLS[:1])
    tools[0]["servers"] = [s for s in tools[0]["servers"] if s["name"] == "filesystem"]
    send(client, agent, tools=tools)
    j = exposure(client, owner, org_id, agent.device_id).json()
    assert [(t["tool_id"], t["egress"]) for t in j["tools"]] == [("claude-desktop", False)]
    assert all(
        not r["egress"] and not r["tool_egress"] for f in j["findings"] for r in f["reachable_by"]
    )


def test_server_egress_follows_the_latest_upload(client, org, agent):
    """Egress is stored on the server itself and updated on every upload."""
    owner, org_id = org
    send(client, agent)
    tools = copy.deepcopy(DEFAULT_TOOLS)
    tools[0]["servers"][1]["egress"] = False  # fetch now reported as local-only
    send(client, agent, tools=tools)
    j = exposure(client, owner, org_id, agent.device_id).json()
    desktop = next(t for t in j["tools"] if t["tool_id"] == "claude-desktop")
    assert {s["name"]: s["egress"] for s in desktop["servers"]} == {
        "fetch": False,
        "filesystem": False,
    }
    assert desktop["egress"] is False


def test_ai_notes_and_status_from_a_version_2_upload(client, org, agent, admin_engine):
    """Schema version 2 carries the on-device AI's notes and whether its checks ran."""
    owner, org_id = org
    body = batch(
        complete=True,
        findings=[
            {
                **finding(f"{HOME}/projects/app/offer.pdf", 1, "confidential-payroll", "p", "high"),
                "ai_note": "ai-label",
            },
            {
                **finding(
                    f"{HOME}/projects/app/a.yaml", 4, "generic-secret-assignment", "g", "low"
                ),
                "ai_note": "likely-example",
            },
            finding(f"{HOME}/projects/app/.env", 2, "aws-access-key-id", "k", "medium"),
        ],
    )
    body["schema_version"] = 2
    body["ai_checks"] = "on"
    r = upload(client, agent, body)
    assert r.status_code == 200, r.text
    assert "ai_checks" not in r.json()["counts"]

    j = exposure(client, owner, org_id, agent.device_id).json()
    assert j["ai_checks"] == "on"
    notes = {f["rule_id"]: f["ai_note"] for f in j["findings"]}
    assert notes == {
        "confidential-payroll": "ai-label",
        "generic-secret-assignment": "likely-example",
        "aws-access-key-id": None,
    }

    # The next scan had the checks off: the status follows the latest upload.
    body2 = batch(complete=True, findings=body["findings"][2:])
    body2["schema_version"] = 2
    body2["ai_checks"] = "off-apple-intelligence"
    assert upload(client, agent, body2).status_code == 200
    j = exposure(client, owner, org_id, agent.device_id).json()
    assert j["ai_checks"] == "off-apple-intelligence"
    assert [f["rule_id"] for f in j["findings"]] == ["aws-access-key-id"]


def test_version_1_upload_with_ai_fields_is_rejected(client, org, agent):
    body = batch()
    body["ai_checks"] = "on"
    assert upload(client, agent, body).status_code == 422
