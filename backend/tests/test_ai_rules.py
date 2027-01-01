"""AI device risk rules (AI-001 to AI-004): evaluated after every upload on the stored model,
stored as findings with rule ids "AI-*", and shown in the exposure API's "risks" list.

Data goes in through the real upload endpoint with a fake agent and is read back through the
exposure API, as the dashboard would."""

import json
from datetime import datetime

import pytest
from sqlalchemy import text

from app.rules.catalog import RULES, VERSION
from tests.test_devices import Agent, _new_token
from tests.test_findings import DEFAULT_FINDINGS, HOME, batch, fp, upload

CONFIG = f"{HOME}/Library/Application Support/Claude/claude_desktop_config.json"


# ---------------------------------------------------------------- helpers


@pytest.fixture
def org(client, make_account, make_org):
    owner = make_account("owner")
    return owner, make_org(owner, "Rules Co")["id"]


def enroll(client, owner, org_id) -> Agent:
    a = Agent()
    assert a.enroll(client, _new_token(client, owner, org_id)).status_code == 201
    return a


@pytest.fixture
def agent(client, org):
    owner, org_id = org
    return enroll(client, owner, org_id)


def send(client, agent, **kw) -> dict:
    r = upload(client, agent, batch(**kw))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "accepted"
    return r.json()


def exposure(client, owner, org_id, device_id, status="open") -> dict:
    r = client.get(
        f"/v1/organizations/{org_id}/devices/{device_id}/exposure",
        headers=owner.headers,
        params={"status": status},
    )
    assert r.status_code == 200, r.text
    return r.json()


def risks(client, org, agent, status="open") -> list[dict]:
    owner, org_id = org
    return exposure(client, owner, org_id, agent.device_id, status)["risks"]


def brief(items: list[dict]) -> list[tuple]:
    return [(r["rule_id"], r["severity"], r["status"], r["subject"]["path"]) for r in items]


def reach(path, write=False, how="mcp-filesystem-args") -> dict:
    return {"path": path, "write": write, "how": how}


def server(name, reaches=(), egress=False, command="npx") -> dict:
    return {"name": name, "command": command, "egress": egress, "reaches": list(reaches)}


def tool(servers, tool_id="claude-desktop", name="Claude Desktop") -> dict:
    return {"id": tool_id, "name": name, "config_path": CONFIG, "servers": servers}


def secret(path, severity="high", line=1, label="s", rule="generic-secret-assignment") -> dict:
    return {
        "path": path,
        "line": line,
        "rule_id": rule,
        "fingerprint": fp(label),
        "severity": severity,
    }


LOCAL_FS = server("filesystem", [reach(f"{HOME}/projects", write=False)])
FETCH = server("fetch", egress=True, command="uvx")
ENV = f"{HOME}/projects/app/.env"


# ---------------------------------------------------------------- the M6-style default upload


def test_default_upload_gives_exactly_the_hand_written_risks(client, org, agent, admin_engine):
    """Expected risks for DEFAULT_TOOLS / DEFAULT_FINDINGS, worked out by hand first:

    - .env (high secret) is read by Claude Code's project server (egress) and Claude Desktop's
      filesystem server (local, but Desktop also has fetch): AI-004, high.
    - keys.txt (medium secret) is read by filesystem, Desktop can send out via fetch: AI-004,
      high (not every secret in it is low).
    - filesystem can write ~/projects, which holds 2 open secrets, one high: AI-003, high.
    - project can write ~/projects/app, which holds the high .env secret: AI-003, high.
    - ~/Documents is read-only and holds no secret; nothing reaches the home folder: no AI-002.
    - Every reader of a secret can send out, so no AI-001.
    """
    send(client, agent)
    got = risks(client, org, agent)
    desktop_fs = {
        "tool_id": "claude-desktop",
        "server": "filesystem",
        "write": True,
        "egress": False,
        "tool_egress": True,
    }
    expected = [
        {
            "rule_id": "AI-003",
            "title": "AI tool can change a folder that holds secrets",
            "severity": "high",
            "status": "open",
            "fix": RULES["AI-003"].fix,
            "subject": {
                "kind": "folder",
                "path": f"{HOME}/projects",
                "tool_id": "claude-desktop",
                "server": "filesystem",
            },
            "evidence": {
                "tool_id": "claude-desktop",
                "server": "filesystem",
                "folder_path": f"{HOME}/projects",
                "write": True,
                "egress": True,
                "how": "mcp-filesystem-args",
                "open_secrets": 2,
            },
        },
        {
            "rule_id": "AI-003",
            "title": "AI tool can change a folder that holds secrets",
            "severity": "high",
            "status": "open",
            "fix": RULES["AI-003"].fix,
            "subject": {
                "kind": "folder",
                "path": f"{HOME}/projects/app",
                "tool_id": "claude-code",
                "server": "project",
            },
            "evidence": {
                "tool_id": "claude-code",
                "server": "project",
                "folder_path": f"{HOME}/projects/app",
                "write": True,
                "egress": True,
                "how": "claude-code-project",
                "open_secrets": 1,
            },
        },
        {
            "rule_id": "AI-004",
            "title": "Secret reachable by an AI tool that can send data out",
            "severity": "high",
            "status": "open",
            "fix": RULES["AI-004"].fix,
            "subject": {"kind": "file", "path": ENV, "tool_id": None, "server": None},
            "evidence": {
                "secrets": [
                    {"rule_id": "generic-secret-assignment", "line": 3, "severity": "high"}
                ],
                "reachable_by": [
                    {
                        "tool_id": "claude-code",
                        "server": "project",
                        "write": True,
                        "egress": True,
                        "tool_egress": True,
                    },
                    desktop_fs,
                ],
            },
        },
        {
            "rule_id": "AI-004",
            "title": "Secret reachable by an AI tool that can send data out",
            "severity": "high",
            "status": "open",
            "fix": RULES["AI-004"].fix,
            "subject": {
                "kind": "file",
                "path": f"{HOME}/projects/notes/keys.txt",
                "tool_id": None,
                "server": None,
            },
            "evidence": {
                "secrets": [{"rule_id": "aws-access-key-id", "line": 12, "severity": "medium"}],
                "reachable_by": [desktop_fs],
            },
        },
    ]
    stable = [
        {
            k: v
            for k, v in r.items()
            if k not in ("id", "first_seen_at", "last_seen_at", "remediation_state")
        }
        for r in got
    ]
    assert stable == expected
    for r in got:
        assert set(r) == {
            "id",
            "rule_id",
            "title",
            "severity",
            "status",
            "fix",
            "first_seen_at",
            "last_seen_at",
            "subject",
            "evidence",
            "remediation_state",
        }
        assert r["remediation_state"] is None
        assert datetime.fromisoformat(r["first_seen_at"]).utcoffset() is not None

    with admin_engine.connect() as c:
        result = c.execute(
            text(
                "SELECT f.rule_id, f.rule_version, f.accessor_id IS NOT NULL AS has_accessor, "
                "s.asset_type FROM findings f JOIN assets s ON s.id = f.asset_id "
                "WHERE s.source_id = :d AND f.rule_id LIKE 'AI-%%' ORDER BY f.rule_id, s.asset_type"
            ),
            {"d": agent.device_id},
        )
        stored = [dict(r._mapping) for r in result]
    assert stored == [
        {
            "rule_id": "AI-003",
            "rule_version": VERSION,
            "has_accessor": True,
            "asset_type": "folder",
        },
        {
            "rule_id": "AI-003",
            "rule_version": VERSION,
            "has_accessor": True,
            "asset_type": "folder",
        },
        {"rule_id": "AI-004", "rule_version": VERSION, "has_accessor": False, "asset_type": "file"},
        {"rule_id": "AI-004", "rule_version": VERSION, "has_accessor": False, "asset_type": "file"},
    ]


# ---------------------------------------------------------------- AI-001 and AI-004


def test_secret_outside_every_reach_gives_no_risk(client, org, agent):
    send(
        client,
        agent,
        tools=[tool([LOCAL_FS, FETCH])],
        findings=[secret(f"{HOME}/Downloads/loose.env")],
    )
    assert risks(client, org, agent) == []


def test_local_only_tool_gives_ai001_not_ai004(client, org, agent):
    send(
        client,
        agent,
        tools=[tool([LOCAL_FS])],
        findings=[
            secret(ENV, "medium", line=2, label="a"),
            secret(ENV, "low", line=9, label="b", rule="private-key"),
        ],
    )
    got = risks(client, org, agent)
    assert brief(got) == [("AI-001", "medium", "open", ENV)]  # the worst secret in the file
    assert got[0]["title"] == "Secret reachable by an AI tool"
    assert got[0]["fix"] == RULES["AI-001"].fix
    assert got[0]["evidence"] == {
        # The low private-key finding doesn't count (only medium and high raise risks).
        "secrets": [
            {"rule_id": "generic-secret-assignment", "line": 2, "severity": "medium"},
        ],
        "reachable_by": [
            {
                "tool_id": "claude-desktop",
                "server": "filesystem",
                "write": False,
                "egress": False,
                "tool_egress": False,
            }
        ],
    }


def test_low_findings_raise_no_risk(client, org, agent):
    """Only medium and high findings raise risks: a file with only low ones gives none, and a
    low finding beside a high one isn't listed as evidence."""
    low_only = f"{HOME}/projects/low.txt"
    send(
        client,
        agent,
        tools=[tool([LOCAL_FS, FETCH])],
        findings=[
            secret(ENV, "low", line=1, label="a"),
            secret(ENV, "high", line=2, label="b"),
            secret(low_only, "low", line=1, label="c"),
            secret(low_only, "low", line=5, label="d"),
        ],
    )
    got = risks(client, org, agent)
    assert brief(got) == [("AI-004", "high", "open", ENV)]
    assert got[0]["evidence"]["secrets"] == [
        {"rule_id": "generic-secret-assignment", "line": 2, "severity": "high"}
    ]


def test_ai004_replaces_ai001_and_back(client, org, agent):
    findings = [secret(ENV, "high")]
    send(client, agent, tools=[tool([LOCAL_FS])], findings=findings, complete=True)
    first = risks(client, org, agent)
    assert brief(first) == [("AI-001", "high", "open", ENV)]

    # Adding a server that sends data out (even in a partial upload) turns it into AI-004,
    # and the AI-001 of the same file is resolved at once: never both.
    r = send(client, agent, tools=[tool([LOCAL_FS, FETCH])], findings=findings)
    assert brief(risks(client, org, agent)) == [("AI-004", "high", "open", ENV)]
    assert brief(risks(client, org, agent, "resolved")) == [("AI-001", "high", "resolved", ENV)]
    every = risks(client, org, agent, "all")
    assert len(every) == 2

    # Removing the egress server (complete scan) flips it back: AI-001 reopens with its id.
    send(client, agent, tools=[tool([LOCAL_FS])], findings=findings, complete=True)
    back = risks(client, org, agent)
    assert brief(back) == [("AI-001", "high", "open", ENV)]
    assert back[0]["id"] == first[0]["id"]
    assert brief(risks(client, org, agent, "resolved")) == [("AI-004", "high", "resolved", ENV)]
    assert r["counts"]["findings"] == 1  # the upload response stays as the contract says


# ---------------------------------------------------------------- AI-002


@pytest.mark.parametrize(
    "path,fires",
    [
        (f"{HOME}/projects", False),
        (f"{HOME}/Library", False),
        ("/Users/Shared/x", False),
        ("/home/bob/code", False),
        (HOME, True),
        ("/Users", True),
        ("/", True),
        ("/home/bob", True),
    ],
)
def test_ai002_fires_only_on_the_whole_home_folder(client, org, agent, path, fires):
    send(client, agent, tools=[tool([server("filesystem", [reach(path)])])], findings=[])
    got = risks(client, org, agent)
    if not fires:
        assert got == []
        return
    assert brief(got) == [("AI-002", "medium", "open", path)]
    assert got[0]["title"] == "AI tool can read your whole home folder"
    assert got[0]["subject"] == {
        "kind": "folder",
        "path": path,
        "tool_id": "claude-desktop",
        "server": "filesystem",
    }


def test_ai002_is_high_when_the_tool_can_send_out(client, org, agent):
    home_fs = server("filesystem", [reach(HOME)])
    code = tool(
        [server("project", [reach(HOME, how="claude-code-project")], egress=True)],
        tool_id="claude-code",
        name="Claude Code",
    )
    send(
        client,
        agent,
        tools=[tool([home_fs]), code],
        findings=[secret(f"{HOME}/notes.txt", "low")],
    )
    got = {(r["rule_id"], r["subject"]["tool_id"]): r for r in risks(client, org, agent)}
    # The low secret in the home folder raises no AI-004 and isn't counted.
    assert set(got) == {("AI-002", "claude-desktop"), ("AI-002", "claude-code")}
    assert got[("AI-002", "claude-desktop")]["severity"] == "medium"
    assert got[("AI-002", "claude-code")]["severity"] == "high"
    assert got[("AI-002", "claude-code")]["evidence"] == {
        "tool_id": "claude-code",
        "server": "project",
        "folder_path": HOME,
        "write": False,
        "egress": True,
        "how": "claude-code-project",
        "open_secrets": 0,
    }

    # Same tool, now with fetch: the Desktop AI-002 goes up to high on the next upload.
    send(client, agent, tools=[tool([home_fs, FETCH]), code], findings=[])
    sev = {
        r["subject"]["tool_id"]: r["severity"]
        for r in risks(client, org, agent)
        if r["rule_id"] == "AI-002"
    }
    assert sev == {"claude-desktop": "high", "claude-code": "high"}


# ---------------------------------------------------------------- AI-003


def test_ai003_needs_write_and_a_secret(client, org, agent):
    folder = f"{HOME}/projects"
    # Read-only reach of a folder with a secret: no AI-003 (only AI-001 on the file).
    send(
        client,
        agent,
        tools=[tool([server("filesystem", [reach(folder, write=False)])])],
        findings=[secret(ENV, "medium")],
        complete=True,
    )
    assert [r["rule_id"] for r in risks(client, org, agent)] == ["AI-001"]

    # Write access, medium secret only: AI-003 medium.
    send(
        client,
        agent,
        tools=[tool([server("filesystem", [reach(folder, write=True)])])],
        findings=[secret(ENV, "medium")],
        complete=True,
    )
    got = {r["rule_id"]: r for r in risks(client, org, agent)}
    assert set(got) == {"AI-001", "AI-003"}
    assert got["AI-003"]["severity"] == "medium"
    assert got["AI-003"]["evidence"]["open_secrets"] == 1
    assert got["AI-003"]["evidence"]["write"] is True
    assert got["AI-003"]["fix"] == RULES["AI-003"].fix

    # A high secret in the folder makes it high; no secret at all removes it.
    send(
        client,
        agent,
        tools=[tool([server("filesystem", [reach(folder, write=True)])])],
        findings=[secret(ENV, "medium"), secret(f"{folder}/b/key.pem", "high", label="k")],
        complete=True,
    )
    got = {r["rule_id"]: r for r in risks(client, org, agent) if r["rule_id"] == "AI-003"}
    assert got["AI-003"]["severity"] == "high"
    assert got["AI-003"]["evidence"]["open_secrets"] == 2
    send(
        client,
        agent,
        tools=[tool([server("filesystem", [reach(folder, write=True)])])],
        findings=[],
        complete=True,
    )
    assert risks(client, org, agent) == []
    assert {r["rule_id"] for r in risks(client, org, agent, "resolved")} == {"AI-001", "AI-003"}


# ---------------------------------------------------------------- lifecycle


def test_rescan_updates_last_seen_without_new_rows(client, org, agent, admin_engine):
    send(client, agent)
    before = risks(client, org, agent)
    with admin_engine.begin() as c:
        c.execute(
            text(
                "UPDATE findings SET first_seen_at = now() - interval '2 days', "
                "last_seen_at = now() - interval '1 day' WHERE organization_id = :o"
            ),
            {"o": org[1]},
        )
    send(client, agent)
    after = risks(client, org, agent)
    assert [r["id"] for r in after] == [r["id"] for r in before]
    for r in after:
        first = datetime.fromisoformat(r["first_seen_at"])
        last = datetime.fromisoformat(r["last_seen_at"])
        assert (last - first).days >= 1  # first_seen kept, last_seen moved to now


def test_fixed_risk_resolves_on_complete_upload_and_reopens(client, org, agent):
    send(client, agent, complete=True)
    before = {r["subject"]["path"]: r["id"] for r in risks(client, org, agent)}

    # A partial upload without the secret resolves nothing.
    send(client, agent, findings=[])
    assert len(risks(client, org, agent)) == 4

    # A complete upload without keys.txt resolves its AI-004; the rest stays open.
    r = send(client, agent, findings=DEFAULT_FINDINGS[:1], complete=True)
    assert r["counts"]["resolved_findings"] == 1  # the secret only; risks are counted apart
    assert brief(risks(client, org, agent, "resolved")) == [
        ("AI-004", "high", "resolved", f"{HOME}/projects/notes/keys.txt")
    ]
    assert len(risks(client, org, agent)) == 3

    # The secret comes back: the same risk row reopens.
    send(client, agent, complete=True)
    now = risks(client, org, agent)
    assert {r["subject"]["path"]: r["id"] for r in now} == before
    assert risks(client, org, agent, "resolved") == []


def test_ingest_and_engine_resolve_only_their_own_rows(client, org, agent, admin_engine):
    """A repeated complete upload resolves nothing at all: the ingest's secret resolution must
    not touch AI-* rows (and the engine must not touch secret rows)."""
    send(client, agent, complete=True)
    r = send(client, agent, complete=True)
    assert r["counts"]["resolved_findings"] == 0
    with admin_engine.connect() as c:
        resolved = c.execute(
            text(
                "SELECT count(*) FROM findings f JOIN assets s ON s.id = f.asset_id "
                "WHERE s.source_id = :d AND f.resolved_at IS NOT NULL"
            ),
            {"d": agent.device_id},
        ).scalar()
    assert resolved == 0

    # Every tool gone, secrets still there: risks resolve, the secret findings stay open.
    send(client, agent, tools=[], complete=True)
    owner, org_id = org
    j = exposure(client, owner, org_id, agent.device_id)
    assert j["risks"] == [] and j["summary"]["open_risks"] == 0
    assert j["summary"]["open_findings"] == 2


def test_duplicate_resend_does_not_run_the_rules(client, org, agent):
    body = batch(complete=True)
    assert upload(client, agent, body).json()["status"] == "accepted"
    before = risks(client, org, agent)
    again = upload(client, agent, {**body, "tools": [], "findings": []})
    assert again.json()["status"] == "duplicate"
    assert risks(client, org, agent) == before


def test_audit_has_risk_counts_only(client, org, agent):
    owner, org_id = org
    send(client, agent)
    send(client, agent, findings=DEFAULT_FINDINGS[:1], complete=True)
    logs = client.get(f"/v1/organizations/{org_id}/audit-logs", headers=owner.headers).json()
    events = [a for a in logs if a["action"] == "device.findings_uploaded"]
    assert len(events) == 2
    details = sorted((e["details"] for e in events), key=lambda d: d["complete"])
    assert (details[0]["risks"], details[0]["resolved_risks"]) == (4, 0)
    assert details[0]["risks_by_rule"] == {"AI-003": 2, "AI-004": 2}
    assert (details[1]["risks"], details[1]["resolved_risks"]) == (3, 1)
    dumped = json.dumps(events)
    assert HOME not in dumped and "filesystem" not in dumped and fp("one") not in dumped


# ---------------------------------------------------------------- secrecy and separation


def test_no_fingerprint_or_secret_anywhere(client, org, agent, admin_engine):
    owner, org_id = org
    send(client, agent)
    bodies = [
        client.get(f"/v1/organizations/{org_id}/exposure/devices", headers=owner.headers).text
    ] + [
        client.get(
            f"/v1/organizations/{org_id}/devices/{agent.device_id}/exposure",
            headers=owner.headers,
            params={"status": s},
        ).text
        for s in ("open", "resolved", "all")
    ]
    for body in bodies:
        assert "fingerprint" not in body
        assert fp("one") not in body and fp("two") not in body
    with admin_engine.connect() as c:
        details = c.execute(
            text("SELECT details::text FROM findings WHERE rule_id LIKE 'AI-%%'")
        ).scalars()
        for d in details:
            assert "fingerprint" not in d and fp("one") not in d and fp("two") not in d


def test_findings_list_stays_secrets_only(client, org, agent):
    owner, org_id = org
    send(client, agent, complete=True)
    send(client, agent, findings=DEFAULT_FINDINGS[:1], complete=True)
    for status in ("open", "resolved", "all"):
        j = exposure(client, owner, org_id, agent.device_id, status)
        assert all(not f["rule_id"].startswith("AI-") for f in j["findings"])
        assert j["risks"] and all(r["rule_id"].startswith("AI-") for r in j["risks"])
    j = exposure(client, owner, org_id, agent.device_id)
    assert j["summary"]["open_findings"] == 1
    assert j["summary"]["by_severity"] == {"high": 1, "medium": 0, "low": 0}
    # Each reach's open_findings counts secrets only.
    counts = [r["open_findings"] for t in j["tools"] for s in t["servers"] for r in s["reaches"]]
    assert sorted(counts) == [0, 1, 1]


def test_status_filter_applies_to_risks(client, org, agent):
    send(client, agent, complete=True)
    send(client, agent, findings=[], complete=True)
    assert risks(client, org, agent) == []
    assert {r["status"] for r in risks(client, org, agent, "resolved")} == {"resolved"}
    assert len(risks(client, org, agent, "resolved")) == 4
    assert len(risks(client, org, agent, "all")) == 4


def test_risks_stay_within_tenant_and_device(client, org, agent, make_account, make_org):
    owner, org_a = org
    mallory = make_account("mallory")
    org_b = make_org(mallory, "Other Co")["id"]
    agent_b = enroll(client, mallory, org_b)
    sibling = enroll(client, owner, org_a)  # same paths on a second device of org A
    for a in (agent, agent_b, sibling):
        send(client, a, complete=True)

    ids = {
        a.device_id: {r["id"] for r in risks(client, (who, where), a)}
        for a, who, where in (
            (agent, owner, org_a),
            (agent_b, mallory, org_b),
            (sibling, owner, org_a),
        )
    }
    assert all(len(v) == 4 for v in ids.values())
    assert len(set().union(*ids.values())) == 12  # nothing shared across devices or tenants

    # Org B's complete upload with nothing in it resolves only org B's risks.
    send(client, agent_b, tools=[], findings=[], complete=True)
    assert len(risks(client, org, agent)) == 4 and len(risks(client, org, sibling)) == 4
    assert risks(client, (mallory, org_b), agent_b) == []

    # Org B cannot read org A's device, and its device list carries only its own risks.
    r = client.get(
        f"/v1/organizations/{org_b}/devices/{agent.device_id}/exposure", headers=mallory.headers
    )
    assert r.status_code == 404
    rows = client.get(f"/v1/organizations/{org_b}/exposure/devices", headers=mallory.headers)
    assert [x["open_risks"] for x in rows.json()] == [0]


def test_device_list_sorts_by_open_high_risks(client, org):
    owner, org_id = org
    quiet = enroll(client, owner, org_id)  # one medium AI-001, two high secrets
    send(
        client,
        quiet,
        tools=[tool([LOCAL_FS])],
        findings=[
            secret(f"{HOME}/projects/a.txt", "medium", label="q1"),
            secret(f"{HOME}/elsewhere/b.txt", "high", label="q2"),
            secret(f"{HOME}/elsewhere/c.txt", "high", label="q3"),
        ],
    )
    risky = enroll(client, owner, org_id)  # one high secret, AI-004 high
    send(client, risky, tools=[tool([LOCAL_FS, FETCH])], findings=[secret(ENV, "high")])
    rows = client.get(f"/v1/organizations/{org_id}/exposure/devices", headers=owner.headers)
    got = [(x["device_id"], x["open_risks"], x["risks_by_severity"]) for x in rows.json()]
    assert got == [
        (risky.device_id, 1, {"high": 1, "medium": 0, "low": 0}),
        (quiet.device_id, 1, {"high": 0, "medium": 1, "low": 0}),
    ]
    assert [x["open_findings"] for x in rows.json()] == [1, 3]
