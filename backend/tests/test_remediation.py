"""Fix-it workflows (wave 3, F1) on real PostgreSQL: the fix of a finding, creating and
changing its remediation, who may do what, dismissing, scans verifying and reopening fixes
(device uploads, MCP event uploads, cloud ingests), the Fix queue, the timeline, the audit
trail, remediation_state on the device and cloud pages, tenant isolation and RLS.

Data goes in through the real upload endpoints with a fake agent, and through the cloud ingest
as the worker runs it."""

import copy
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests.cloud_support import add_member, connect, ingest_as_app, synthetic_inventory
from tests.test_devices import Agent, _new_token
from tests.test_findings import DEFAULT_FINDINGS, DEFAULT_TOOLS, HOME, batch, fp, upload
from tests.test_mcp_events import age_events, ev, send

ENV_FILE = f"{HOME}/projects/app/.env"
KEYS_FILE = f"{HOME}/projects/notes/keys.txt"


# ---------------------------------------------------------------- helpers


@pytest.fixture
def org(client, make_account, make_org):
    owner = make_account("owner")
    return owner, make_org(owner, "Fix Co")["id"]


@pytest.fixture
def agent(client, org):
    owner, org_id = org
    a = Agent()
    assert a.enroll(client, _new_token(client, owner, org_id)).status_code == 201
    scan(client, a, complete=True)
    return a


def scan(client, agent, **kw) -> dict:
    r = upload(client, agent, batch(**kw))
    assert r.status_code == 200, r.text
    return r.json()


def base(org_id) -> str:
    return f"/v1/organizations/{org_id}"


def exposure(client, account, org_id, agent, status="open") -> dict:
    r = client.get(
        f"{base(org_id)}/devices/{agent.device_id}/exposure",
        headers=account.headers,
        params={"status": status},
    )
    assert r.status_code == 200, r.text
    return r.json()


def secret_id(client, org, agent, path=ENV_FILE) -> str:
    owner, org_id = org
    found = [f for f in exposure(client, owner, org_id, agent, "all")["findings"]]
    return next(f["id"] for f in found if f["path"] == path)


def risk_id(client, org, agent, rule_id, **subject) -> str:
    owner, org_id = org
    for r in exposure(client, owner, org_id, agent, "all")["risks"]:
        if r["rule_id"] == rule_id and all(r["subject"][k] == v for k, v in subject.items()):
            return r["id"]
    raise AssertionError(f"no {rule_id} risk {subject}")


def get_fix(client, account, org_id, finding_id):
    return client.get(f"{base(org_id)}/findings/{finding_id}/fix", headers=account.headers)


def put(client, account, org_id, finding_id, **body):
    return client.put(
        f"{base(org_id)}/findings/{finding_id}/remediation", json=body, headers=account.headers
    )


def ok_put(client, account, org_id, finding_id, **body) -> dict:
    r = put(client, account, org_id, finding_id, **body)
    assert r.status_code == 200, r.text
    return r.json()


def events(client, account, org_id, remediation_id) -> list[dict]:
    r = client.get(f"{base(org_id)}/remediations/{remediation_id}/events", headers=account.headers)
    assert r.status_code == 200, r.text
    return r.json()


def queue(client, account, org_id, **params) -> dict:
    r = client.get(f"{base(org_id)}/remediations", headers=account.headers, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def rows(engine, sql: str, **params):
    with engine.connect() as c:
        return c.execute(text(sql), params).mappings().all()


def finding_status(engine, finding_id) -> str:
    return rows(engine, "SELECT status FROM findings WHERE id = :i", i=finding_id)[0]["status"]


def audit(engine, org_id) -> list[dict]:
    return list(
        rows(
            engine,
            "SELECT action, actor_user_id, details FROM audit_logs WHERE organization_id = :o "
            "AND action LIKE 'remediation.%%' ORDER BY occurred_at, id",
            o=org_id,
        )
    )


def member(client, make_account, org, role):
    owner, org_id = org
    account = make_account(role)
    add_member(client, owner, org_id, account, role)
    return account


WITHOUT_ENV = [f for f in DEFAULT_FINDINGS if f["path"] != ENV_FILE]


# ---------------------------------------------------------------- the fix of a finding


def test_fix_of_a_device_secret(client, org, agent):
    owner, org_id = org
    fid = secret_id(client, org, agent)
    r = get_fix(client, owner, org_id, fid)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["finding"] == {
        "id": fid,
        "rule_id": "generic-secret-assignment",
        "title": "Secret in a file",
        "severity": "high",
        "status": "open",
        "subject": {
            "kind": "file",
            "label": ENV_FILE,
            "path": ENV_FILE,
            "tool_id": None,
            "server": None,
            "arn": None,
        },
        "source": "device",
        "device_id": agent.device_id,
        "cloud_account_id": None,
    }
    assert body["fix"]["steps"] and body["fix"]["verify"] == "next_scan"
    assert body["fix"]["agent_command"] is None and body["fix"]["cloud_commands"] == []
    assert body["remediation"] is None
    assert fp("one") not in r.text  # never the fingerprint


def test_fix_of_a_folder_risk_has_the_agent_command(client, org, agent):
    owner, org_id = org
    rid = risk_id(client, org, agent, "AI-003", tool_id="claude-desktop", server="filesystem")
    body = get_fix(client, owner, org_id, rid).json()
    assert body["finding"]["subject"]["kind"] == "folder"
    assert body["finding"]["subject"]["path"] == f"{HOME}/projects"
    assert body["fix"]["agent_command"] == (
        "datashield-agent fix narrow-folders --tool claude-desktop --server filesystem "
        f"--keep {HOME}/projects/YOUR-PROJECT-FOLDER"
    )


def test_fix_of_a_file_risk_wraps_a_server(client, org, agent):
    owner, org_id = org
    rid = risk_id(client, org, agent, "AI-004", path=ENV_FILE)
    body = get_fix(client, owner, org_id, rid).json()
    assert body["finding"]["subject"]["kind"] == "file"
    assert body["fix"]["agent_command"].startswith("datashield-agent fix wrap-server --tool ")
    assert "fingerprint" not in str(body)


def test_fix_of_an_unknown_finding_is_404(client, org, agent):
    owner, org_id = org
    assert get_fix(client, owner, org_id, uuid.uuid4()).status_code == 404
    assert put(client, owner, org_id, uuid.uuid4(), state="in_progress").status_code == 404


# ---------------------------------------------------------------- changing a remediation


def test_create_then_change_with_timeline_and_audit(client, org, agent, admin_engine):
    owner, org_id = org
    fid = secret_id(client, org, agent)
    first = ok_put(client, owner, org_id, fid, state="in_progress", note="Moving it to 1Password")
    assert first["finding_id"] == fid and first["state"] == "in_progress"
    assert first["note"] == "Moving it to 1Password" and first["assignee"] is None
    assert first["dismissed_reason"] is None and first["verified_at"] is None

    second = ok_put(
        client, owner, org_id, fid, state="fixed_pending_verify", assignee_user_id=str(owner.id)
    )
    assert second["id"] == first["id"]  # one remediation per finding
    assert second["assignee"] == {"id": str(owner.id), "email": owner.email}
    assert second["note"] == "Moving it to 1Password"  # left alone when not sent

    # Nothing changes: no new event.
    ok_put(client, owner, org_id, fid, state="fixed_pending_verify")

    timeline = events(client, owner, org_id, first["id"])
    assert [(e["kind"], e["from_state"], e["to_state"]) for e in timeline] == [
        ("created", None, "in_progress"),
        ("updated", "in_progress", "fixed_pending_verify"),
    ]
    assert timeline[0]["note"] == "Moving it to 1Password"
    assert timeline[0]["actor"] == {"id": str(owner.id), "email": owner.email}
    assert timeline[1]["assignee_changed"] is True
    assert timeline[1]["assignee"]["id"] == str(owner.id)

    got = audit(admin_engine, org_id)
    assert [a["action"] for a in got] == ["remediation.created", "remediation.updated"]
    assert all(a["actor_user_id"] == owner.id for a in got)
    assert "1Password" not in str(got)  # the note's text stays out of the audit trail
    assert got[0]["details"]["note_changed"] is True

    fix = get_fix(client, owner, org_id, fid).json()
    assert fix["remediation"]["state"] == "fixed_pending_verify"


def test_bad_changes_are_422(client, org, make_account, agent):
    owner, org_id = org
    fid = secret_id(client, org, agent)
    assert put(client, owner, org_id, fid, state="verified").status_code == 422
    assert put(client, owner, org_id, fid, state="done").status_code == 422
    assert put(client, owner, org_id, fid, state="dismissed").status_code == 422
    assert (
        put(client, owner, org_id, fid, state="open", dismissed_reason="other").status_code == 422
    )
    assert put(client, owner, org_id, fid, note="x" * 2001).status_code == 422
    assert put(client, owner, org_id, fid, note="bell\x07").status_code == 422
    assert put(client, owner, org_id, fid, surprise=1).status_code == 422
    stranger = make_account("stranger")
    r = put(client, owner, org_id, fid, assignee_user_id=str(stranger.id))
    assert r.status_code == 422
    assert put(client, owner, org_id, fid, assignee_user_id=str(uuid.uuid4())).status_code == 422
    # Nothing was stored by the refused calls.
    assert queue(client, owner, org_id)["items"] == []


def test_dismiss_suppresses_the_finding_and_reopen_opens_it(client, org, agent, admin_engine):
    owner, org_id = org
    fid = secret_id(client, org, agent)
    out = ok_put(client, owner, org_id, fid, state="dismissed", dismissed_reason="false_positive")
    assert out["state"] == "dismissed" and out["dismissed_reason"] == "false_positive"
    assert finding_status(admin_engine, fid) == "suppressed"
    assert fid not in {f["id"] for f in exposure(client, owner, org_id, agent, "all")["findings"]}

    # A rescan that still finds it leaves it suppressed and the fix dismissed.
    scan(client, agent, complete=True)
    assert finding_status(admin_engine, fid) == "suppressed"
    assert get_fix(client, owner, org_id, fid).json()["remediation"]["state"] == "dismissed"
    assert get_fix(client, owner, org_id, fid).json()["finding"]["status"] == "suppressed"

    # The reason can change while it stays dismissed.
    out = ok_put(client, owner, org_id, fid, dismissed_reason="accepted_risk")
    assert out["state"] == "dismissed" and out["dismissed_reason"] == "accepted_risk"

    out = ok_put(client, owner, org_id, fid, state="open")
    assert out["state"] == "open" and out["dismissed_reason"] is None
    assert finding_status(admin_engine, fid) == "open"
    row = next(f for f in exposure(client, owner, org_id, agent)["findings"] if f["id"] == fid)
    assert row["remediation_state"] == "open"
    kinds = [
        (e["to_state"], e["dismissed_reason"]) for e in events(client, owner, org_id, out["id"])
    ]
    assert kinds == [
        ("dismissed", "false_positive"),
        ("dismissed", "accepted_risk"),
        ("open", None),
    ]


def test_dismissing_a_resolved_finding_and_reopening_it(client, org, agent, admin_engine):
    owner, org_id = org
    fid = secret_id(client, org, agent)
    scan(client, agent, findings=WITHOUT_ENV, complete=True)
    assert finding_status(admin_engine, fid) == "resolved"
    ok_put(client, owner, org_id, fid, state="dismissed", dismissed_reason="other")
    assert finding_status(admin_engine, fid) == "suppressed"
    ok_put(client, owner, org_id, fid, state="in_progress")
    assert finding_status(admin_engine, fid) == "open"
    # The next complete scan without it resolves it again, and verifies the fix.
    scan(client, agent, findings=WITHOUT_ENV, complete=True)
    assert finding_status(admin_engine, fid) == "resolved"
    assert get_fix(client, owner, org_id, fid).json()["remediation"]["state"] == "verified"


# ---------------------------------------------------------------- permissions


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_members_read_but_only_owners_admins_and_assignee_change(
    client, org, make_account, agent, role
):
    owner, org_id = org
    account = member(client, make_account, org, role)
    fid = secret_id(client, org, agent)

    assert get_fix(client, account, org_id, fid).status_code == 200
    assert put(client, account, org_id, fid, state="in_progress").status_code == 403  # create
    rem = ok_put(client, owner, org_id, fid)
    assert rem["state"] == "open"
    assert put(client, account, org_id, fid, state="in_progress").status_code == 403
    assert queue(client, account, org_id)["counts"]["open"] == 1
    assert len(events(client, account, org_id, rem["id"])) == 1

    # Assigned: they may change state and note, not the assignee.
    ok_put(client, owner, org_id, fid, assignee_user_id=str(account.id))
    out = ok_put(client, account, org_id, fid, state="fixed_pending_verify", note="done")
    assert out["state"] == "fixed_pending_verify" and out["note"] == "done"
    assert put(client, account, org_id, fid, assignee_user_id=str(owner.id)).status_code == 403
    assert put(client, account, org_id, fid, assignee_user_id=None).status_code == 403
    ok_put(client, account, org_id, fid, state="dismissed", dismissed_reason="accepted_risk")


def test_admin_can_do_everything(client, org, make_account, agent):
    owner, org_id = org
    admin = member(client, make_account, org, "admin")
    analyst = member(client, make_account, org, "analyst")
    fid = secret_id(client, org, agent)
    out = ok_put(client, admin, org_id, fid, state="in_progress", assignee_user_id=str(analyst.id))
    assert out["assignee"]["email"] == analyst.email
    out = ok_put(client, admin, org_id, fid, assignee_user_id=None)
    assert out["assignee"] is None


def test_tenants_stay_apart(client, org, agent, make_account, make_org, app_engine):
    owner, org_id = org
    fid = secret_id(client, org, agent)
    rem = ok_put(client, owner, org_id, fid, state="in_progress")

    mallory = make_account("mallory")
    other_org = make_org(mallory, "Other Co")["id"]
    # Through their own organization: the finding and the fix don't exist.
    assert get_fix(client, mallory, other_org, fid).status_code == 404
    assert put(client, mallory, other_org, fid, state="open").status_code == 404
    r = client.get(f"{base(other_org)}/remediations/{rem['id']}/events", headers=mallory.headers)
    assert r.status_code == 404
    assert queue(client, mallory, other_org)["items"] == []
    # Through ours: not a member.
    assert get_fix(client, mallory, org_id, fid).status_code == 404
    assert put(client, mallory, org_id, fid, state="open").status_code == 404

    # RLS: the app role in the other tenant's context sees no remediation or event.
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": other_org})
        assert c.execute(text("SELECT count(*) FROM remediations")).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM remediation_events")).scalar() == 0
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": org_id})
        assert c.execute(text("SELECT count(*) FROM remediations")).scalar() == 1


def test_app_role_cannot_change_the_timeline_or_delete(client, org, agent, app_engine):
    owner, org_id = org
    ok_put(client, owner, org_id, secret_id(client, org, agent), state="in_progress")
    for sql in (
        "UPDATE remediation_events SET note = 'x'",
        "DELETE FROM remediation_events",
        "DELETE FROM remediations",
    ):
        with pytest.raises(DBAPIError, match="permission denied"):
            with app_engine.begin() as c:
                c.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": org_id})
                c.execute(text(sql))


def test_one_remediation_per_finding_in_the_database(client, org, agent, admin_engine):
    owner, org_id = org
    fid = secret_id(client, org, agent)
    ok_put(client, owner, org_id, fid)
    with pytest.raises(DBAPIError):
        with admin_engine.begin() as c:
            c.execute(
                text(
                    "INSERT INTO remediations (organization_id, finding_id, created_by) "
                    "VALUES (:o, :f, :u)"
                ),
                {"o": org_id, "f": fid, "u": owner.id},
            )


# ---------------------------------------------------------------- scans verify and reopen


def test_device_scan_verifies_then_reopens(client, org, agent, admin_engine):
    owner, org_id = org
    fid = secret_id(client, org, agent)
    rem = ok_put(client, owner, org_id, fid, state="fixed_pending_verify")

    # A partial scan that doesn't mention the file changes nothing.
    scan(client, agent, findings=WITHOUT_ENV, complete=False)
    assert get_fix(client, owner, org_id, fid).json()["remediation"]["state"] == (
        "fixed_pending_verify"
    )

    scan(client, agent, findings=WITHOUT_ENV, complete=True)
    fix = get_fix(client, owner, org_id, fid).json()
    assert fix["finding"]["status"] == "resolved"
    assert fix["remediation"]["state"] == "verified" and fix["remediation"]["verified_at"]
    row = next(
        f for f in exposure(client, owner, org_id, agent, "resolved")["findings"] if f["id"] == fid
    )
    assert row["remediation_state"] == "verified"

    # The secret comes back: the fix goes back to open and keeps its history.
    scan(client, agent, complete=True)
    fix = get_fix(client, owner, org_id, fid).json()
    assert fix["finding"]["status"] == "open"
    assert fix["remediation"]["state"] == "open" and fix["remediation"]["verified_at"] is None
    timeline = events(client, owner, org_id, rem["id"])
    assert [(e["kind"], e["from_state"], e["to_state"], e["actor"]) for e in timeline] == [
        ("created", None, "fixed_pending_verify", {"id": str(owner.id), "email": owner.email}),
        ("verified", "fixed_pending_verify", "verified", None),
        ("reopened", "verified", "open", None),
    ]
    scans = [a for a in audit(admin_engine, org_id) if a["actor_user_id"] is None]
    assert [a["action"] for a in scans] == ["remediation.verified", "remediation.reopened"]
    assert scans[0]["details"] == {
        "finding_id": fid,
        "from": "fixed_pending_verify",
        "to": "verified",
    }


def test_an_open_fix_stays_open_when_its_finding_resolves(client, org, agent):
    owner, org_id = org
    fid = secret_id(client, org, agent)
    keys = secret_id(client, org, agent, KEYS_FILE)
    ok_put(client, owner, org_id, fid)  # open
    ok_put(client, owner, org_id, keys, state="in_progress")
    scan(client, agent, findings=[], complete=True)
    assert get_fix(client, owner, org_id, fid).json()["remediation"]["state"] == "open"
    assert get_fix(client, owner, org_id, keys).json()["remediation"]["state"] == "verified"


def test_a_risk_fix_is_verified_when_the_rule_stops_firing(client, org, agent):
    owner, org_id = org
    rid = risk_id(client, org, agent, "AI-003", tool_id="claude-desktop", server="filesystem")
    ok_put(client, owner, org_id, rid, state="in_progress")
    # The filesystem server loses write access to ~/projects.
    tools = copy.deepcopy(DEFAULT_TOOLS)
    for reach in tools[0]["servers"][0]["reaches"]:
        reach["write"] = False
    scan(client, agent, tools=tools, complete=True)
    fix = get_fix(client, owner, org_id, rid).json()
    assert fix["finding"]["status"] == "resolved"
    assert fix["remediation"]["state"] == "verified"
    risks = exposure(client, owner, org_id, agent, "all")["risks"]
    assert next(r for r in risks if r["id"] == rid)["remediation_state"] == "verified"
    # Everything else on the page has no fix yet.
    assert all(r["remediation_state"] is None for r in risks if r["id"] != rid)


def test_mcp_events_upload_verifies_a_proxy_risk(client, org, agent, admin_engine):
    owner, org_id = org
    send(client, agent, [ev()])
    rid = risk_id(client, org, agent, "AI-005")
    ok_put(client, owner, org_id, rid, state="fixed_pending_verify")
    age_events(admin_engine, agent.device_id, 31)
    send(client, agent)  # nothing new for 30 days: the risk resolves
    fix = get_fix(client, owner, org_id, rid).json()
    assert fix["finding"]["subject"]["kind"] == "server"
    assert fix["finding"]["subject"]["label"] == "claude-desktop/fetch"
    assert fix["remediation"]["state"] == "verified"
    send(client, agent, [ev()])  # it happens again
    assert get_fix(client, owner, org_id, rid).json()["remediation"]["state"] == "open"


def test_another_devices_scan_leaves_the_fix_alone(client, org, agent):
    owner, org_id = org
    fid = secret_id(client, org, agent)
    scan(client, agent, findings=WITHOUT_ENV, complete=True)  # resolved before the fix
    ok_put(client, owner, org_id, fid, state="fixed_pending_verify")
    other = Agent()
    assert other.enroll(client, _new_token(client, owner, org_id)).status_code == 201
    scan(client, other, complete=True)
    assert get_fix(client, owner, org_id, fid).json()["remediation"]["state"] == (
        "fixed_pending_verify"
    )
    scan(client, agent, findings=WITHOUT_ENV, complete=True)
    assert get_fix(client, owner, org_id, fid).json()["remediation"]["state"] == "verified"


# ---------------------------------------------------------------- cloud


@pytest.fixture
def cloud(client, org, app_engine):
    owner, org_id = org
    account = connect(client, owner, org_id)
    ingest_as_app(app_engine, org_id, account["id"], synthetic_inventory())
    return account["id"]


def inventory(client, account, org_id, cloud_id, status="open") -> dict:
    r = client.get(
        f"{base(org_id)}/cloud-accounts/{cloud_id}/inventory",
        headers=account.headers,
        params={"status": status},
    )
    assert r.status_code == 200, r.text
    return r.json()


def cloud_finding(client, org, cloud_id, rule_id, arn) -> str:
    owner, org_id = org
    found = inventory(client, owner, org_id, cloud_id, "all")["findings"]
    return next(f["id"] for f in found if f["rule_id"] == rule_id and f["subject_arn"] == arn)


def test_cloud_fix_and_verify(client, org, cloud, app_engine):
    owner, org_id = org
    arn = "arn:aws:s3:::ds-synth-open-config"
    fid = cloud_finding(client, org, cloud, "AWS-S3-003", arn)
    body = get_fix(client, owner, org_id, fid).json()
    assert body["finding"]["source"] == "cloud"
    assert body["finding"]["cloud_account_id"] == cloud and body["finding"]["device_id"] is None
    assert body["finding"]["subject"] == {
        "kind": "bucket",
        "label": arn,
        "path": None,
        "tool_id": None,
        "server": None,
        "arn": arn,
    }
    assert body["fix"]["agent_command"] is None
    assert body["fix"]["cloud_commands"] == [
        "aws s3api put-bucket-versioning --bucket ds-synth-open-config "
        "--versioning-configuration Status=Enabled"
    ]

    ok_put(client, owner, org_id, fid, state="in_progress")
    rows_ = inventory(client, owner, org_id, cloud)["findings"]
    assert next(f for f in rows_ if f["id"] == fid)["remediation_state"] == "in_progress"
    assert all(f["remediation_state"] is None for f in rows_ if f["id"] != fid)

    fixed = synthetic_inventory()
    for b in fixed["buckets"]:
        if b["name"] == "ds-synth-open-config":
            b["versioning"] = "Enabled"
    ingest_as_app(app_engine, org_id, cloud, fixed)
    fix = get_fix(client, owner, org_id, fid).json()
    assert fix["finding"]["status"] == "resolved"
    assert fix["remediation"]["state"] == "verified"

    ingest_as_app(app_engine, org_id, cloud, synthetic_inventory())
    assert get_fix(client, owner, org_id, fid).json()["remediation"]["state"] == "open"


def test_cloud_access_key_fix_names_the_key_by_last_4(client, org, cloud):
    owner, org_id = org
    found = inventory(client, owner, org_id, cloud, "all")["findings"]
    key = next(f for f in found if f["rule_id"] in ("AWS-IAM-003", "AWS-IAM-004"))
    body = get_fix(client, owner, org_id, key["id"]).json()
    last4 = key["details"]["key_last4"]
    assert body["fix"]["cloud_commands"][-1].endswith(
        f"--access-key-id KEY-ID-ENDING-IN-{last4} --status Inactive"
    )


# ---------------------------------------------------------------- the Fix queue


def test_fix_queue_filters_and_counts(client, org, make_account, agent, cloud):
    owner, org_id = org
    analyst = member(client, make_account, org, "analyst")
    env = secret_id(client, org, agent)
    keys = secret_id(client, org, agent, KEYS_FILE)
    bucket = cloud_finding(client, org, cloud, "AWS-S3-003", "arn:aws:s3:::ds-synth-public-site")
    ok_put(client, owner, org_id, env, state="in_progress", assignee_user_id=str(analyst.id))
    ok_put(client, owner, org_id, keys, state="dismissed", dismissed_reason="false_positive")
    ok_put(client, owner, org_id, bucket, assignee_user_id=str(owner.id))

    everything = queue(client, owner, org_id)
    assert everything["counts"] == {
        "open": 1,
        "in_progress": 1,
        "fixed_pending_verify": 0,
        "verified": 0,
        "dismissed": 1,
    }
    assert {i["finding"]["id"] for i in everything["items"]} == {env, keys, bucket}
    item = next(i for i in everything["items"] if i["finding"]["id"] == env)
    assert item["finding"]["source"] == "device"
    assert item["finding"]["device_id"] == agent.device_id
    assert item["finding"]["subject"]["path"] == ENV_FILE
    assert item["assignee"]["email"] == analyst.email
    assert fp("one") not in str(everything)

    mine = queue(client, analyst, org_id, assignee="me")
    assert [i["finding"]["id"] for i in mine["items"]] == [env]
    assert mine["counts"]["in_progress"] == 1 and mine["counts"]["dismissed"] == 0
    by_id = queue(client, owner, org_id, assignee=str(owner.id))
    assert [i["finding"]["id"] for i in by_id["items"]] == [bucket]

    cloud_only = queue(client, owner, org_id, source="cloud")
    assert [i["finding"]["source"] for i in cloud_only["items"]] == ["cloud"]
    assert cloud_only["items"][0]["finding"]["cloud_account_id"] == cloud
    device_only = queue(client, owner, org_id, source="device")
    assert {i["finding"]["id"] for i in device_only["items"]} == {env, keys}

    dismissed = queue(client, owner, org_id, state="dismissed")
    assert [i["finding"]["id"] for i in dismissed["items"]] == [keys]
    assert dismissed["counts"] == everything["counts"]  # counts ignore the state filter

    for bad in ({"assignee": "someone"}, {"state": "done"}, {"source": "laptop"}):
        r = client.get(f"{base(org_id)}/remediations", headers=owner.headers, params=bad)
        assert r.status_code == 422


def test_events_of_an_unknown_remediation_is_404(client, org):
    owner, org_id = org
    r = client.get(f"{base(org_id)}/remediations/{uuid.uuid4()}/events", headers=owner.headers)
    assert r.status_code == 404
