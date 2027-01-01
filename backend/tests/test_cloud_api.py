"""Cloud accounts API: setup texts, role checks per membership role, PATCH validation, verify
with a fake or moto session, disable, scan queueing (409 when one is active), tenant
isolation (API and RLS) and the inventory shape the dashboard reads."""

import re

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.cloud.aws import AwsAccessError
from app.cloud.router import get_session_factory
from tests.cloud_support import (
    ROLE_ARN,
    SYNTH_ACCOUNT,
    add_member,
    base,
    connect,
    ingest_as_app,
    rows,
    synthetic_inventory,
)
from tests.unit.cloud.synthetic import load_build_account

EXTERNAL_ID = re.compile(r"^ds-[0-9a-f]{32}$")


@pytest.fixture
def org(client, make_account, make_org):
    owner = make_account("owner")
    return owner, make_org(owner, "Cloud Co")["id"]


@pytest.fixture
def session_factory(client):
    """Override how verify gets an AWS session; reset after the test."""
    app = client.app

    def install(factory):
        app.dependency_overrides[get_session_factory] = lambda: factory

    yield install
    app.dependency_overrides.pop(get_session_factory, None)


def accounts_url(org_id, *parts) -> str:
    return "/".join([f"{base(org_id)}/cloud-accounts", *[str(p) for p in parts]])


def audit_actions(engine, org_id) -> list[str]:
    return [
        r["action"]
        for r in rows(
            engine,
            "SELECT action FROM audit_logs WHERE organization_id = :o AND action LIKE 'cloud%%' "
            "ORDER BY occurred_at",
            o=org_id,
        )
    ]


# ---------------------------------------------------------------- create and read


def test_create_returns_external_id_and_setup(client, org, admin_engine):
    owner, org_id = org
    r = client.post(
        accounts_url(org_id),
        json={"provider": "aws", "account_id": SYNTH_ACCOUNT, "name": "Production"},
        headers=owner.headers,
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["provider"] == "aws" and body["account_id"] == SYNTH_ACCOUNT
    assert body["name"] == "Production" and body["status"] == "pending"
    assert body["role_arn"] is None and body["last_scan"] is None
    assert body["coverage"] is None and body["last_verify_error"] is None
    assert EXTERNAL_ID.match(body["external_id"])

    setup = body["setup"]
    assert setup["role_name"] == "DataShieldReadOnly"
    assert isinstance(setup["trust_policy"], dict)
    assert isinstance(setup["permissions_policy"], dict)
    (statement,) = setup["trust_policy"]["Statement"]
    assert statement["Condition"]["StringEquals"]["sts:ExternalId"] == body["external_id"]
    assert statement["Principal"]["AWS"].startswith("arn:aws:iam::")
    actions = [
        a
        for st in setup["permissions_policy"]["Statement"]
        for a in (st["Action"] if isinstance(st["Action"], list) else [st["Action"]])
    ]
    assert actions and all(
        a.split(":")[1].startswith(("List", "Get", "Generate", "Describe")) for a in actions
    )
    assert isinstance(setup["cloudformation_yaml"], str)
    assert body["external_id"] in setup["cloudformation_yaml"]

    # Each integration gets its own external ID.
    other = connect(client, owner, org_id, aws_account="111122223333", role_arn=None)
    assert other["external_id"] != body["external_id"]

    listed = client.get(accounts_url(org_id), headers=owner.headers).json()
    assert [a["id"] for a in listed] == [body["id"], other["id"]]
    one = client.get(accounts_url(org_id, body["id"]), headers=owner.headers).json()
    assert one["external_id"] == body["external_id"] and one["setup"] == setup
    assert audit_actions(admin_engine, org_id) == ["cloud_account.created"] * 2


def test_same_account_twice_is_409_and_bad_bodies_422(client, org):
    owner, org_id = org
    connect(client, owner, org_id, role_arn=None)
    r = client.post(
        accounts_url(org_id),
        json={"provider": "aws", "account_id": SYNTH_ACCOUNT, "name": "Again"},
        headers=owner.headers,
    )
    assert r.status_code == 409
    for body in (
        {"provider": "aws", "account_id": "12345", "name": "x"},
        {"provider": "gcp", "account_id": "210987654321", "name": "x"},
        {"provider": "aws", "account_id": "210987654321", "name": ""},
        {"provider": "aws", "account_id": "210987654321", "name": "x", "external_id": "mine"},
    ):
        r = client.post(accounts_url(org_id), json=body, headers=owner.headers)
        assert r.status_code == 422, body


def test_unknown_account_is_404(client, org):
    owner, org_id = org
    missing = "00000000-0000-4000-8000-000000000000"
    assert client.get(accounts_url(org_id, missing), headers=owner.headers).status_code == 404
    assert client.get(f"{base(org_id)}/scans/{missing}", headers=owner.headers).status_code == 404


# ---------------------------------------------------------------- roles


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_members_read_but_only_owners_and_admins_write(client, org, make_account, role):
    owner, org_id = org
    acc = connect(client, owner, org_id)
    member = make_account(role)
    add_member(client, owner, org_id, member, role)

    for path in ("", acc["id"], f"{acc['id']}/scans", f"{acc['id']}/inventory"):
        url = accounts_url(org_id, path) if path else accounts_url(org_id)
        assert client.get(url, headers=member.headers).status_code == 200, url
    # The access view is a read too (404 here only because nothing was scanned yet).
    r = client.get(
        accounts_url(org_id, acc["id"], "access"),
        params={"bucket_arn": "arn:aws:s3:::nothing-scanned"},
        headers=member.headers,
    )
    assert r.status_code == 404, r.text

    writes = [
        ("post", accounts_url(org_id), {"account_id": "210987654321", "name": "x"}),
        ("patch", accounts_url(org_id, acc["id"]), {"name": "renamed"}),
        ("patch", accounts_url(org_id, acc["id"]), {"scan_schedule": "off"}),
        ("post", accounts_url(org_id, acc["id"], "verify"), None),
        ("delete", accounts_url(org_id, acc["id"]), None),
        ("post", accounts_url(org_id, acc["id"], "scans"), None),
    ]
    for method, url, body in writes:
        kwargs = {"json": body} if body is not None else {}
        r = getattr(client, method)(url, headers=member.headers, **kwargs)
        assert r.status_code == 403, (method, url, r.text)


def test_admin_can_write(client, org, make_account, admin_engine):
    owner, org_id = org
    admin = make_account("admin")
    add_member(client, owner, org_id, admin, "admin")
    acc = connect(client, admin, org_id)
    r = client.post(accounts_url(org_id, acc["id"], "scans"), headers=admin.headers)
    assert r.status_code == 202, r.text
    with admin_engine.begin() as c:  # keep the shared queue empty for the worker tests
        c.execute(
            text("UPDATE scan_jobs SET status = 'failed' WHERE id = :j"), {"j": r.json()["id"]}
        )


# ---------------------------------------------------------------- patch


def test_patch_role_arn_name_and_regions(client, org, admin_engine):
    owner, org_id = org
    acc = connect(client, owner, org_id, role_arn=None)
    url = accounts_url(org_id, acc["id"])

    for bad in (
        "arn:aws:iam::210987654321:role/DataShieldReadOnly",  # another account
        "arn:aws:iam::123456789012:user/DataShieldReadOnly",
        "not an arn",
    ):
        r = client.patch(url, json={"role_arn": bad}, headers=owner.headers)
        assert r.status_code == 422, bad
    assert client.patch(url, json={"regions": ["mars-1"]}, headers=owner.headers).status_code == 422
    assert client.patch(url, json={"status": "verified"}, headers=owner.headers).status_code == 422

    r = client.patch(
        url,
        json={"role_arn": f" {ROLE_ARN} ", "name": "Prod 2", "regions": ["us-east-1"]},
        headers=owner.headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["role_arn"] == ROLE_ARN and body["name"] == "Prod 2"
    assert body["regions"] == ["us-east-1"] and body["status"] == "pending"
    details = rows(
        admin_engine,
        "SELECT details FROM audit_logs WHERE organization_id = :o "
        "AND action = 'cloud_account.updated'",
        o=org_id,
    )
    assert [d["details"]["fields"] for d in details] == [["role_arn", "name", "regions"]]


# ---------------------------------------------------------------- verify


def test_verify_with_a_moto_session(client, org, session_factory, admin_engine):
    owner, org_id = org
    acc = connect(client, owner, org_id)
    seen = []
    with load_build_account().synthetic_account() as sess:

        def factory(role_arn, external_id):
            seen.append((role_arn, external_id))
            return sess

        session_factory(factory)
        r = client.post(accounts_url(org_id, acc["id"], "verify"), headers=owner.headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert seen == [(ROLE_ARN, acc["external_id"])]
    assert body["status"] == "verified" and body["last_verify_error"] is None
    assert body["last_verified_at"] is not None
    assert body["coverage"] and {"permission", "status", "feature"} <= set(body["coverage"][0])
    assert "cloud_account.verified" in audit_actions(admin_engine, org_id)


def test_verify_account_mismatch(client, org, session_factory):
    owner, org_id = org
    acc = connect(client, owner, org_id, aws_account="111122223333")
    with load_build_account().synthetic_account() as sess:  # lives in 123456789012
        session_factory(lambda *_: sess)
        r = client.post(accounts_url(org_id, acc["id"], "verify"), headers=owner.headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "failed" and body["last_verify_error"] == "account_mismatch"
    assert SYNTH_ACCOUNT not in r.text  # never the other account's id


def test_verify_access_denied(client, org, session_factory):
    owner, org_id = org
    acc = connect(client, owner, org_id)

    def denied(*_):
        raise AwsAccessError("AssumeRole", "AccessDenied")

    session_factory(denied)
    r = client.post(accounts_url(org_id, acc["id"], "verify"), headers=owner.headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "failed"
    assert r.json()["last_verify_error"] == "AssumeRole: AccessDenied"


def test_verify_needs_a_role_arn(client, org, session_factory):
    owner, org_id = org
    acc = connect(client, owner, org_id, role_arn=None)
    session_factory(lambda *_: pytest.fail("no AWS call without a role"))
    r = client.post(accounts_url(org_id, acc["id"], "verify"), headers=owner.headers)
    assert r.status_code == 409


# ---------------------------------------------------------------- disable and scans


def test_disable_keeps_data_and_blocks_scans(client, org, session_factory, admin_engine):
    owner, org_id = org
    acc = connect(client, owner, org_id)
    r = client.delete(accounts_url(org_id, acc["id"]), headers=owner.headers)
    assert r.status_code == 200 and r.json()["status"] == "disabled"
    assert client.get(accounts_url(org_id, acc["id"]), headers=owner.headers).status_code == 200
    assert (
        client.post(accounts_url(org_id, acc["id"], "scans"), headers=owner.headers).status_code
        == 409
    )
    session_factory(lambda *_: pytest.fail("no AWS call for a disabled account"))
    assert (
        client.post(accounts_url(org_id, acc["id"], "verify"), headers=owner.headers).status_code
        == 409
    )
    assert "cloud_account.disabled" in audit_actions(admin_engine, org_id)


def test_scan_is_queued_once(client, org, admin_engine):
    owner, org_id = org
    acc = connect(client, owner, org_id)
    no_role = connect(client, owner, org_id, aws_account="111122223333", role_arn=None)
    assert (
        client.post(accounts_url(org_id, no_role["id"], "scans"), headers=owner.headers).status_code
        == 409
    )

    r = client.post(accounts_url(org_id, acc["id"], "scans"), headers=owner.headers)
    assert r.status_code == 202, r.text
    job = r.json()
    assert job["status"] == "queued" and job["cloud_account_id"] == acc["id"]
    assert job["started_at"] is None and job["finished_at"] is None
    assert job["summary"] is None and job["error"] is None
    assert job["progress"]["stage"] == "queued"

    again = client.post(accounts_url(org_id, acc["id"], "scans"), headers=owner.headers)
    assert again.status_code == 409

    assert client.get(f"{base(org_id)}/scans/{job['id']}", headers=owner.headers).json() == job
    listed = client.get(accounts_url(org_id, acc["id"], "scans"), headers=owner.headers).json()
    assert [j["id"] for j in listed] == [job["id"]]
    one = client.get(accounts_url(org_id, acc["id"]), headers=owner.headers).json()
    assert one["last_scan"]["id"] == job["id"]
    assert "cloud_scan.requested" in audit_actions(admin_engine, org_id)

    # Once it has finished, another scan can be queued.
    with admin_engine.begin() as c:
        c.execute(text("UPDATE scan_jobs SET status = 'succeeded' WHERE id = :j"), {"j": job["id"]})
    r = client.post(accounts_url(org_id, acc["id"], "scans"), headers=owner.headers)
    assert r.status_code == 202
    with admin_engine.begin() as c:  # keep the shared queue empty for the worker tests
        c.execute(
            text("UPDATE scan_jobs SET status = 'failed' WHERE id = :j"), {"j": r.json()["id"]}
        )


# ---------------------------------------------------------------- isolation


def test_tenant_isolation(client, org, make_account, make_org, app_engine, admin_engine):
    owner, org_id = org
    acc = connect(client, owner, org_id)
    job = client.post(accounts_url(org_id, acc["id"], "scans"), headers=owner.headers).json()
    with admin_engine.begin() as c:
        c.execute(text("UPDATE scan_jobs SET status = 'failed' WHERE id = :j"), {"j": job["id"]})

    other = make_account("other")
    other_org = make_org(other, "Other Cloud")["id"]
    # Through its own organization: not found, empty list.
    assert client.get(accounts_url(other_org), headers=other.headers).json() == []
    for path in (acc["id"], f"{acc['id']}/inventory", f"{acc['id']}/scans"):
        assert client.get(accounts_url(other_org, path), headers=other.headers).status_code == 404
    assert (
        client.get(f"{base(other_org)}/scans/{job['id']}", headers=other.headers).status_code == 404
    )
    for method, path in (("patch", acc["id"]), ("delete", acc["id"])):
        kwargs = {"json": {"name": "hijack"}} if method == "patch" else {}
        r = getattr(client, method)(accounts_url(other_org, path), headers=other.headers, **kwargs)
        assert r.status_code == 404
    # Not a member of the first organization at all.
    assert client.get(accounts_url(org_id), headers=other.headers).status_code == 404
    assert client.get(accounts_url(org_id)).status_code == 401

    # RLS itself, without the API: the other tenant's context sees none of it and can't write it.
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": other_org})
        assert c.execute(text("SELECT count(*) FROM cloud_accounts")).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM scan_jobs")).scalar() == 0
        assert (
            c.execute(
                text("UPDATE cloud_accounts SET name = 'x' WHERE id = :a RETURNING id"),
                {"a": acc["id"]},
            ).first()
            is None
        )
    with pytest.raises(DBAPIError, match="row-level security|violates foreign key"):
        with app_engine.begin() as c:
            c.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": other_org})
            c.execute(
                text("INSERT INTO scan_jobs (organization_id, cloud_account_id) VALUES (:o, :a)"),
                {"o": org_id, "a": acc["id"]},
            )
    with pytest.raises(DBAPIError, match="permission denied"):
        with app_engine.begin() as c:
            c.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": org_id})
            c.execute(text("DELETE FROM cloud_accounts WHERE id = :a"), {"a": acc["id"]})


# ---------------------------------------------------------------- inventory


def test_inventory_shape(client, org, app_engine):
    owner, org_id = org
    acc = connect(client, owner, org_id)
    empty = client.get(accounts_url(org_id, acc["id"], "inventory"), headers=owner.headers)
    assert empty.status_code == 200
    assert empty.json() == {
        "buckets": [],
        "identities": [],
        "findings": [],
        "databases": [],
        "keys": [],
        "trails": [],
        "counts": {
            "buckets": 0,
            "identities": 0,
            "findings": {"high": 0, "medium": 0, "low": 0},
            "databases": 0,
            "keys": 0,
            "trails": 0,
        },
    }

    ingest_as_app(app_engine, org_id, acc["id"], synthetic_inventory())
    r = client.get(accounts_url(org_id, acc["id"], "inventory"), headers=owner.headers)
    assert r.status_code == 200, r.text
    inv = r.json()
    assert inv["counts"] == {
        "buckets": 5,
        "identities": 9,
        "findings": {"high": 6, "medium": 4, "low": 8},
        "databases": 0,
        "keys": 0,
        "trails": 0,
    }

    buckets = {b["name"]: b for b in inv["buckets"]}
    assert len(buckets) == 5
    site = buckets["ds-synth-public-site"]
    assert set(site) == {
        "id",
        "name",
        "arn",
        "region",
        "attributes",
        "open_findings",
        "reachable_by",
    }
    assert site["arn"] == "arn:aws:s3:::ds-synth-public-site"
    assert site["open_findings"] == {"high": 1, "medium": 0, "low": 2}
    for key in (
        "region",
        "public_access_block",
        "policy_is_public",
        "acl_public",
        "encryption",
        "versioning",
        "logging_enabled",
        "tags",
    ):
        assert key in site["attributes"]
    assert site["region"] == site["attributes"]["region"]
    reach = buckets["ds-synth-open-config"]["reachable_by"]
    assert reach
    assert set(reach[0]) == {
        "accessor_id",
        "name",
        "type",
        "can_read",
        "can_write",
        "conditional",
        "principal_kind",
        "principal_arn",
        "via",
        "decision",
        "confidence",
        "limits",
    }
    # A v1 scan's edges read as attached-policy rows.
    for row in (r for b in buckets.values() for r in b["reachable_by"]):
        assert row["via"] == ["identity_policy"] and row["confidence"] == "inferred"
        assert row["decision"] == ("conditional" if row["conditional"] else "allowed")
        assert (
            row["principal_kind"] == {"aws_iam_user": "user", "aws_iam_role": "role"}[row["type"]]
        )
        assert row["principal_arn"].startswith("arn:aws:iam::")
    assert sum(len(b["reachable_by"]) for b in buckets.values()) == 21

    identities = {i["name"]: i for i in inv["identities"]}
    admin = identities["ds-synth-admin"]
    assert set(admin) == {
        "id",
        "name",
        "arn",
        "type",
        "attributes",
        "open_findings",
        "can_reach_buckets",
    }
    assert admin["type"] == "aws_iam_user"
    assert admin["arn"] == f"arn:aws:iam::{SYNTH_ACCOUNT}:user/ds-synth-admin"
    assert admin["open_findings"] == {"high": 1, "medium": 2, "low": 0}
    attrs = admin["attributes"]
    for key in (
        "mfa_active",
        "password_enabled",
        "password_last_used_at",
        "access_keys",
        "last_used_at",
        "is_admin",
    ):
        assert key in attrs
    assert attrs["is_admin"] is True
    assert set(attrs["access_keys"][0]) == {
        "key_id_last4",
        "status",
        "created_at",
        "last_used_at",
    }
    assert sum(i["can_reach_buckets"] for i in identities.values()) == 21

    findings = inv["findings"]
    assert len(findings) == 18
    assert set(findings[0]) == {
        "id",
        "rule_id",
        "title",
        "severity",
        "status",
        "subject_arn",
        "details",
        "fix",
        "first_seen_at",
        "last_seen_at",
        "remediation_state",
    }
    assert {f["remediation_state"] for f in findings} == {None}
    order = {"high": 0, "medium": 1, "low": 2}
    assert [order[f["severity"]] for f in findings] == sorted(
        order[f["severity"]] for f in findings
    )
    assert all(f["title"] and f["fix"] and f["status"] == "open" for f in findings)
    assert not re.search(r"(AKIA|ASIA)[A-Z0-9]{16}", r.text)

    # status filter: nothing resolved yet.
    resolved = client.get(
        accounts_url(org_id, acc["id"], "inventory"),
        params={"status": "resolved"},
        headers=owner.headers,
    ).json()
    assert resolved["findings"] == [] and resolved["counts"]["findings"]["high"] == 6
