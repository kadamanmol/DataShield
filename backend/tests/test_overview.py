"""The organization-wide reads behind the Overview, AI access and Findings pages. Data goes in
through the real uploads and is read back as the dashboard would."""

import json

import pytest
from sqlalchemy import event, text

from tests.cloud_support import connect, ingest_as_app, synthetic_inventory
from tests.test_devices import Agent, _new_token
from tests.test_findings import DEFAULT_FINDINGS, DEFAULT_TOOLS, HOME, batch, fp, upload
from tests.test_mcp_events import ev
from tests.test_mcp_events import send as send_events
from tests.test_pagination import add_device, add_finding


@pytest.fixture
def org(client, make_account, make_org):
    owner = make_account("owner")
    return owner, make_org(owner, "Overview Co")["id"]


def enroll(client, owner, org_id) -> Agent:
    a = Agent()
    assert a.enroll(client, _new_token(client, owner, org_id)).status_code == 201
    return a


def scan(client, agent, **kw) -> None:
    r = upload(client, agent, batch(complete=True, **kw))
    assert r.status_code == 200, r.text


@pytest.fixture
def agent(client, org):
    a = enroll(client, *org)
    scan(client, a)
    return a


def get(client, org, path, **params):
    owner, org_id = org
    r = client.get(f"/v1/organizations/{org_id}/{path}", headers=owner.headers, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def reach(client, org, tool="claude-desktop", **params):
    return get(client, org, f"ai-tools/{tool}/reach", **params)


# ---------------------------------------------------------------- overview


def test_an_empty_organization(client, org):
    o = get(client, org, "overview")
    assert (o["devices"], o["devices_scanned"], o["last_upload_at"]) == (0, 0, None)
    assert o["tools"] == o["fix_first"] == o["top_devices"] == o["cloud_accounts"] == []
    assert o["open_risks"] == {"high": 0, "medium": 0, "low": 0}
    assert o["mcp"]["events"] == {"logged": 0, "redacted": 0, "blocked": 0}
    assert get(client, org, "findings") == []
    assert reach(client, org)["folders"] == []


def test_overview_adds_up_over_devices(client, org, agent):
    second = enroll(client, *org)
    scan(client, second, tools=DEFAULT_TOOLS[:1])
    enroll(client, *org)  # never scanned
    o = get(client, org, "overview")
    assert (o["devices"], o["devices_scanned"]) == (3, 2)
    assert {t["tool_id"]: t["devices"] for t in o["tools"]} == {
        "claude-desktop": 2,
        "claude-code": 1,
    }
    rows = get(client, org, "exposure/devices")
    for field, per_device in (("open_risks", "risks_by_severity"), ("open_secrets", "by_severity")):
        for severity in ("high", "medium", "low"):
            assert o[field][severity] == sum(r[per_device][severity] for r in rows)
    assert o["folders"] == sum(r["folders"] for r in rows)
    assert o["files_with_secrets"] == 4
    assert [d["device_id"] for d in o["top_devices"]] == [
        r["device_id"] for r in rows if r["open_risks"]
    ]
    assert o["fix_first"] and all(f["severity"] == "high" for f in o["fix_first"])


def test_tool_risks_match_the_findings_list(client, org, agent):
    risks = get(client, org, "findings")
    for tool in get(client, org, "overview")["tools"]:
        mine = [r for r in risks if tool["tool_id"] in r["tools"]]
        assert tool["open_risks"] == len(mine) > 0
        assert tool["high_risks"] == sum(r["severity"] == "high" for r in mine)


def test_a_tool_that_is_gone_is_not_counted(client, org, agent):
    scan(client, agent, tools=DEFAULT_TOOLS[1:])
    assert [t["tool_id"] for t in get(client, org, "overview")["tools"]] == ["claude-code"]
    assert reach(client, org)["folders"] == []


def test_overview_cloud_and_mcp(client, org, agent, app_engine):
    owner, org_id = org
    account = connect(client, owner, org_id)
    ingest_as_app(app_engine, org_id, account["id"], synthetic_inventory())
    send_events(client, agent, events=[ev(), ev(action="redacted"), ev(action="blocked")])
    o = get(client, org, "overview")
    assert sum(o["open_cloud"].values()) == len(get(client, org, "findings", kind="cloud"))
    assert o["cloud_accounts"][0]["open_findings"] == o["open_cloud"]
    assert o["mcp"]["events"] == {"logged": 1, "redacted": 1, "blocked": 1}
    assert o["mcp"]["top_devices"][0]["events"] == 3
    assert o["fix_first"][0]["rule_id"] == "AI-005"  # a secret that already went out comes first
    cloud = get(client, org, "findings", kind="cloud")[0]
    assert cloud["cloud_account_name"] == "Prod" and cloud["device_id"] is None


def test_marked_as_fixed_leaves_fix_first(client, org, agent):
    owner, org_id = org
    first = get(client, org, "overview")["fix_first"][0]
    r = client.put(
        f"/v1/organizations/{org_id}/findings/{first['id']}/remediation",
        headers=owner.headers,
        json={"state": "fixed_pending_verify"},
    )
    assert r.status_code == 200, r.text
    o = get(client, org, "overview")
    assert first["id"] not in [f["id"] for f in o["fix_first"]]
    assert o["fixes"]["fixed_pending_verify"] == 1


# ---------------------------------------------------------------- findings


def test_secrets_name_every_tool_that_reaches_them(client, org, agent):
    found = {f["subject"]["path"]: f for f in get(client, org, "findings", kind="secret")}
    env, notes = found[f"{HOME}/projects/app/.env"], found[f"{HOME}/projects/notes/keys.txt"]
    # The file's parent is claude-code's deeper folder; claude-desktop reaches it from above.
    assert env["tools"] == ["claude-code", "claude-desktop"] and env["line"] == 3
    assert notes["tools"] == ["claude-desktop"]
    assert [f["severity"] for f in found.values()] == ["high", "medium"]
    assert env["device_name"]


def test_findings_filters_and_pages(client, org, agent, admin_engine):
    _, org_id = org
    other = add_device(admin_engine, org_id)
    for i in range(7):
        add_finding(
            admin_engine, org_id, other, "private-key", ("critical", "medium", "low")[i % 3]
        )
    add_finding(admin_engine, org_id, other, "AI-005", "high", via="accessor")
    everything = get(client, org, "findings", kind="secret")
    assert len(everything) == 9
    ranks = ["high medium low".split().index(f["severity"]) for f in everything]
    assert ranks == sorted(ranks)

    owner = org[0]
    walked, cursor = [], None
    while True:
        params = {"kind": "secret", "limit": 2} | ({"cursor": cursor} if cursor else {})
        r = client.get(f"/v1/organizations/{org_id}/findings", headers=owner.headers, params=params)
        walked += [f["id"] for f in r.json()]
        cursor = r.headers.get("X-Next-Cursor")
        if not cursor:
            break
        last = cursor
    assert walked == [f["id"] for f in everything]
    # A cursor continues only the list it came from.
    r = client.get(
        f"/v1/organizations/{org_id}/findings",
        headers=owner.headers,
        params={"kind": "risk", "cursor": last},
    )
    assert r.status_code == 422

    assert len(get(client, org, "findings", kind="secret", device_id=other)) == 7
    assert len(get(client, org, "findings", kind="risk", device_id=other)) == 1  # no asset
    assert len(get(client, org, "findings", kind="secret", severity="high")) == 4
    assert get(client, org, "findings", status="resolved") == []


def test_dismissed_findings_have_their_own_list(client, org, agent):
    owner, org_id = org
    f = get(client, org, "findings", kind="secret")[0]
    r = client.put(
        f"/v1/organizations/{org_id}/findings/{f['id']}/remediation",
        headers=owner.headers,
        json={"state": "dismissed", "dismissed_reason": "accepted_risk"},
    )
    assert r.status_code == 200, r.text
    assert f["id"] not in [x["id"] for x in get(client, org, "findings", kind="secret")]
    (gone,) = get(client, org, "findings", kind="secret", status="dismissed")
    assert gone["id"] == f["id"] and gone["remediation_state"] == "dismissed"


# ---------------------------------------------------------------- one tool's reach


def test_reach_lists_folders_worst_first(client, org, agent):
    r = reach(client, org)
    assert r["folders_total"] == 2
    projects, documents = r["folders"]
    assert projects["path"] == f"{HOME}/projects" and projects["write"] is True
    assert projects["severity"] == "high" and projects["egress"] is True
    assert projects["servers"] == ["filesystem"]
    assert [f["path"] for f in projects["files"]] == [
        f"{HOME}/projects/app/.env",
        f"{HOME}/projects/notes/keys.txt",
    ]
    env = projects["files"][0]
    assert env["secrets"][0]["rule_id"] == "generic-secret-assignment"
    assert env["risks"][0]["rule_id"] == "AI-004"
    assert [x["rule_id"] for x in projects["risks"]] == ["AI-003"]
    assert documents["severity"] is None and documents["files"] == []
    assert [f["path"] for f in reach(client, org, only_risks=True)["folders"]] == [projects["path"]]


def test_nested_folders_and_lookalike_paths(client, org):
    agent = enroll(client, *org)
    tool = json.loads(json.dumps(DEFAULT_TOOLS[0]))
    tool["servers"][0]["reaches"] = [
        {"path": p, "write": False, "how": "mcp-filesystem-args"}
        for p in (f"{HOME}/work", f"{HOME}/work/deep")
    ]
    found = [
        {**DEFAULT_FINDINGS[0], "path": f"{HOME}/{p}", "fingerprint": fp(p)}
        for p in ("work/a.env", "work/deep/b.env", "work-old/c.env")
    ]
    scan(client, agent, tools=[tool], findings=found)
    got = {f["path"]: [x["path"] for x in f["files"]] for f in reach(client, org)["folders"]}
    assert got == {
        f"{HOME}/work": [f"{HOME}/work/a.env"],  # not the file below the deeper folder ...
        f"{HOME}/work/deep": [f"{HOME}/work/deep/b.env"],  # ... and never work-old
    }


def test_reach_of_the_whole_disk_and_of_a_windows_folder(client, org):
    agent = enroll(client, *org)
    tool = json.loads(json.dumps(DEFAULT_TOOLS[0]))
    tool["servers"][0]["reaches"] = [
        {"path": p, "write": False, "how": "mcp-filesystem-args"} for p in ("/", "C:\\Users\\al")
    ]
    found = [
        {**DEFAULT_FINDINGS[0], "path": p, "fingerprint": fp(p)}
        for p in ("/etc/x.env", "C:\\Users\\al\\w\\y.env")
    ]
    scan(client, agent, tools=[tool], findings=found)
    got = {f["path"]: [x["path"] for x in f["files"]] for f in reach(client, org)["folders"]}
    assert got == {"/": ["/etc/x.env"], "C:\\Users\\al": ["C:\\Users\\al\\w\\y.env"]}


def test_reach_pages(client, org, agent):
    scan(client, enroll(client, *org))
    whole = [(f["device_id"], f["path"]) for f in reach(client, org)["folders"]]
    parts = [reach(client, org, limit=1, offset=i) for i in range(4)]
    assert [(p["folders"][0]["device_id"], p["folders"][0]["path"]) for p in parts] == whole
    assert {p["folders_total"] for p in parts} == {4}


# ---------------------------------------------------------------- safety


PATHS = (
    "overview",
    "findings",
    "findings?kind=secret",
    "findings?kind=cloud",
    "ai-tools/claude-desktop/reach",
)


def test_other_tenants_see_nothing(client, org, agent, make_account, make_org):
    _, org_id = org
    stranger = make_account("stranger")
    own = make_org(stranger, "Other Co")["id"]
    for path in PATHS:
        assert (
            client.get(f"/v1/organizations/{org_id}/{path}", headers=stranger.headers).status_code
            == 404
        )
        body = client.get(f"/v1/organizations/{own}/{path}", headers=stranger.headers).text
        assert HOME not in body and str(agent.device_id) not in body


def test_viewers_can_read_and_no_fingerprint_leaves(client, org, agent, make_account):
    owner, org_id = org
    viewer = make_account("viewer")
    r = client.post(
        f"/v1/organizations/{org_id}/members",
        json={"email": viewer.email, "role": "viewer"},
        headers=owner.headers,
    )
    assert r.status_code == 201
    for path in PATHS:
        r = client.get(f"/v1/organizations/{org_id}/{path}", headers=viewer.headers)
        assert r.status_code == 200
        assert "fingerprint" not in r.text and fp("one") not in r.text


def test_query_count_does_not_grow(client, org, agent, app_engine, admin_engine):
    owner, org_id = org
    seen: list[str] = []

    def count(conn, cursor, statement, *args):
        seen.append(statement)

    def measure() -> list[int]:
        out = []
        for path in PATHS[:3] + PATHS[4:]:
            seen.clear()
            event.listen(app_engine, "before_cursor_execute", count)
            try:
                assert (
                    client.get(
                        f"/v1/organizations/{org_id}/{path}", headers=owner.headers
                    ).status_code
                    == 200
                )
            finally:
                event.remove(app_engine, "before_cursor_execute", count)
            out.append(len(seen))
        return out

    small = measure()
    for _ in range(3):
        scan(client, enroll(client, *org))
    assert measure() == small and max(small) <= 26
    with admin_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM findings")).scalar_one() > 0
