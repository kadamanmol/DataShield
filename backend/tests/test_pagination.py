"""Paging of the list endpoints (app.common.pagination): devices, members, exposure devices and
cloud accounts. Rows go in with SQL so that sort keys can tie."""

import json
import uuid
from base64 import urlsafe_b64decode

import pytest
from sqlalchemy import event, text

PATHS = ("devices", "members", "exposure/devices", "cloud-accounts")
TIED = "2026-05-01T12:00:00.123456+00:00"


def _id(path: str, row: dict) -> str:
    return row[{"members": "user_id", "exposure/devices": "device_id"}.get(path, "id")]


def add_device(engine, org_id, name="mac", at=TIED, high=0, risks=0) -> str:
    device_id = str(uuid.uuid4())
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO devices (id, organization_id, name, platform, enrolled_at) "
                "VALUES (:d, :o, :n, 'macos', :at)"
            ),
            {"d": device_id, "o": org_id, "n": name, "at": at},
        )
    for i in range(high + risks):
        add_finding(engine, org_id, device_id, "AI-004" if i >= high else "private-key", "high")
    return device_id


def add_finding(engine, org_id, device_id, rule_id, severity, via="asset", status="open"):
    """One finding on a new file of the device, or (via="accessor") on a new MCP server."""
    p = {"o": org_id, "d": device_id, "i": uuid.uuid4(), "r": rule_id, "s": severity, "st": status}
    if via == "asset":
        source = (
            "INSERT INTO assets (id, organization_id, source_kind, source_id, asset_type, "
            "external_key) VALUES (:i, :o, 'device', :d, 'file', gen_random_uuid()::text)"
        )
    else:
        source = (
            "INSERT INTO accessors (id, organization_id, source_kind, source_id, accessor_type, "
            "name, external_key) "
            "VALUES (:i, :o, 'device', :d, 'mcp_server', 'srv', gen_random_uuid()::text)"
        )
    with engine.begin() as c:
        c.execute(text(source), p)
        c.execute(
            text(
                f"INSERT INTO findings (organization_id, rule_id, rule_version, severity, status, "  # noqa: S608
                f"{via}_id, dedup_key) VALUES (:o, :r, '1', :s, :st, :i, gen_random_uuid()::text)"
            ),
            p,
        )


def add_member(engine, org_id, at=TIED) -> str:
    user_id = str(uuid.uuid4())
    with engine.begin() as c:
        c.execute(
            text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
            {"u": user_id, "e": f"{user_id}@example.com"},
        )
        c.execute(
            text(
                "INSERT INTO memberships (organization_id, user_id, role, created_at) "
                "VALUES (:o, :u, 'viewer', :at)"
            ),
            {"o": org_id, "u": user_id, "at": at},
        )
    return user_id


def add_cloud_account(engine, org_id, at=TIED, scans=2) -> str:
    account_id = str(uuid.uuid4())
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO cloud_accounts (id, organization_id, provider, account_id, name, "
                "external_id, created_at) VALUES (:i, :o, 'aws', "
                "lpad((random() * 999999999999)::bigint::text, 12, '0'), 'Prod', 'ds-x', :at)"
            ),
            {"i": account_id, "o": org_id, "at": at},
        )
        for n in range(scans):
            c.execute(
                text(
                    "INSERT INTO scan_jobs (organization_id, cloud_account_id, scan_type, status, "
                    "created_at) VALUES (:o, :i, 'aws_inventory', 'succeeded', "
                    "now() - :n * interval '1 day')"
                ),
                {"i": account_id, "o": org_id, "n": n},
            )
    return account_id


ADD = {
    "devices": add_device,
    "members": add_member,
    "exposure/devices": add_device,
    "cloud-accounts": add_cloud_account,
}


@pytest.fixture
def org(client, make_account, make_org):
    owner = make_account("owner")
    return owner, make_org(owner, "Paging Co")["id"]


def get(client, org, path, **params):
    owner, org_id = org
    return client.get(f"/v1/organizations/{org_id}/{path}", headers=owner.headers, params=params)


def fill(engine, org, path, rows: int) -> None:
    """Bring the list to this many rows (the owner is already a member)."""
    for _ in range(rows - (1 if path == "members" else 0)):
        ADD[path](engine, org[1])


def walk(client, org, path, limit, between=None) -> list[list[dict]]:
    pages, cursor = [], None
    while True:
        r = get(client, org, path, limit=limit, **({"cursor": cursor} if cursor else {}))
        assert r.status_code == 200, r.text
        pages.append(r.json())
        cursor = r.headers.get("X-Next-Cursor")
        if cursor is None:
            return pages
        assert len(pages[-1]) == limit
        assert len(pages) < 50
        if between:
            between()


def ids(path, pages) -> list[str]:
    return [_id(path, row) for page in pages for row in page]


@pytest.mark.parametrize("path", PATHS)
def test_walk_with_ties_matches_the_whole_list(client, org, admin_engine, path):
    fill(admin_engine, org, path, 8)
    whole = get(client, org, path)
    assert whole.status_code == 200 and "X-Next-Cursor" not in whole.headers
    assert isinstance(whole.json(), list) and len(whole.json()) == 8

    pages = walk(client, org, path, 3)
    assert [len(p) for p in pages] == [3, 3, 2]
    assert [row for p in pages for row in p] == whole.json()
    assert len(set(ids(path, pages))) == 8


@pytest.mark.parametrize("path", PATHS)
def test_exact_limit_has_no_next_page(client, org, admin_engine, path):
    fill(admin_engine, org, path, 4)
    r = get(client, org, path, limit=4)
    assert len(r.json()) == 4 and "X-Next-Cursor" not in r.headers
    assert [len(p) for p in walk(client, org, path, 2)] == [2, 2]
    r = get(client, org, path, limit=3)
    assert len(r.json()) == 3 and r.headers["X-Next-Cursor"]


def test_default_limit_is_100(client, org, admin_engine):
    with admin_engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO devices (organization_id, name, platform) "
                "SELECT :o, 'm' || g, 'macos' FROM generate_series(1, 101) g"
            ),
            {"o": org[1]},
        )
    for path in ("devices", "exposure/devices"):
        first = get(client, org, path)
        assert len(first.json()) == 100
        rest = get(client, org, path, cursor=first.headers["X-Next-Cursor"])
        assert len(rest.json()) == 1 and "X-Next-Cursor" not in rest.headers


@pytest.mark.parametrize("path", PATHS)
def test_rows_inserted_during_the_walk(client, org, admin_engine, path):
    fill(admin_engine, org, path, 7)
    before = ids(path, [get(client, org, path).json()])

    def insert():  # before, among and after the rows already there
        for at in ("2020-01-01T00:00:00+00:00", TIED, "2030-01-01T00:00:00+00:00")[: len(added)]:
            ADD[path](admin_engine, org[1], at=at)
        added.clear()  # once: the walk has to end

    added = [1, 2, 3]
    seen = ids(path, walk(client, org, path, 2, between=insert))
    assert len(seen) == len(set(seen))  # nothing twice
    assert [i for i in seen if i in before] == before  # nothing skipped, same order


def test_orders_stay_as_they_were(client, org, admin_engine):
    _, org_id = org
    old = add_device(admin_engine, org_id, at="2026-01-01T00:00:00+00:00")
    new = add_device(admin_engine, org_id, at="2026-02-01T00:00:00+00:00")
    assert ids("devices", walk(client, org, "devices", 1)) == [new, old]  # newest first

    first = add_cloud_account(admin_engine, org_id, at="2026-01-01T00:00:00+00:00")
    second = add_cloud_account(admin_engine, org_id, at="2026-02-01T00:00:00+00:00")
    assert ids("cloud-accounts", walk(client, org, "cloud-accounts", 1)) == [first, second]

    early = add_member(admin_engine, org_id, at="2020-01-01T00:00:00+00:00")
    assert ids("members", walk(client, org, "members", 1)) == [early, str(org[0].id)]


@pytest.mark.parametrize("limit", [1, 2, 3, 200])
def test_exposure_order_and_counts(client, org, admin_engine, limit):
    """High risks, then high findings, then the name by code point, then the id."""
    _, org_id = org
    tied = sorted(add_device(admin_engine, org_id, name="alpha") for _ in range(2))
    upper = add_device(admin_engine, org_id, name="Zulu")
    accent = add_device(admin_engine, org_id, name="éclair")
    one_high = add_device(admin_engine, org_id, name="zz", high=1)
    critical = add_device(admin_engine, org_id, name="zz")
    for _ in range(2):  # critical counts as high
        add_finding(admin_engine, org_id, critical, "private-key", "critical")
    one_risk = add_device(admin_engine, org_id, name="zz", risks=1)
    proxy = add_device(admin_engine, org_id, name="zz")
    for _ in range(2):  # MCP proxy risks hang on the server, not on a file
        add_finding(admin_engine, org_id, proxy, "AI-005", "high", via="accessor")
    # None of these move a device up.
    add_finding(admin_engine, org_id, tied[1], "private-key", "high", status="resolved")
    add_finding(admin_engine, org_id, tied[1], "private-key", "medium")
    add_finding(admin_engine, org_id, tied[1], "AI-001", "low")

    path = "exposure/devices"
    pages = walk(client, org, path, limit)
    assert ids(path, pages) == [proxy, one_risk, critical, one_high, upper, *tied, accent]
    rows = {r["device_id"]: r for p in pages for r in p}
    assert rows[proxy]["risks_by_severity"] == {"high": 2, "medium": 0, "low": 0}
    assert rows[critical]["by_severity"] == {"high": 2, "medium": 0, "low": 0}
    assert (rows[tied[1]]["open_findings"], rows[tied[1]]["open_risks"]) == (1, 1)
    assert (rows[tied[0]]["open_findings"], rows[tied[0]]["open_risks"]) == (0, 0)


@pytest.mark.parametrize("path", PATHS)
def test_bad_cursors_are_refused(client, org, admin_engine, path):
    fill(admin_engine, org, path, 3)
    good = get(client, org, path, limit=1).headers["X-Next-Cursor"]
    payload, signature = good.split(".")
    tampered = ("A" if payload[0] != "A" else "B") + payload[1:]
    flipped = "0" if signature[-1] != "0" else "1"
    for bad in (
        "",
        "x",
        "é.é",
        ".",
        payload,
        f"{payload}.",
        f"{tampered}.{signature}",
        f"{payload}.{signature[:-1]}{flipped}",
        f"{good}x",
        "a" * 501,
    ):
        r = get(client, org, path, cursor=bad)
        assert r.status_code == 422, (bad, r.text)
        assert r.json()["error"]["code"] == "validation_error"
    assert get(client, org, path, cursor=good).status_code == 200


def test_cursor_belongs_to_one_list_and_one_tenant(client, org, make_org, admin_engine):
    owner, org_id = org
    other = (owner, make_org(owner, "Second Co")["id"])  # the same person, in both tenants
    for path in PATHS:
        fill(admin_engine, org, path, 3)
        fill(admin_engine, other, path, 3)
    cursors = {p: get(client, org, p, limit=1).headers["X-Next-Cursor"] for p in PATHS}
    for path, cursor in cursors.items():
        r = get(client, other, path, cursor=cursor)
        assert r.status_code == 422, (path, r.text)
        assert org_id not in r.text
        for elsewhere in PATHS:
            if elsewhere != path:
                assert get(client, org, elsewhere, cursor=cursor).status_code == 422

    mine = {i for p in ("devices", "cloud-accounts") for i in ids(p, walk(client, org, p, 2))}
    theirs = {i for p in ("devices", "cloud-accounts") for i in ids(p, walk(client, other, p, 2))}
    assert mine and theirs and not mine & theirs


def test_non_member_gets_404_even_with_a_valid_cursor(client, org, make_account, admin_engine):
    fill(admin_engine, org, "devices", 3)
    cursor = get(client, org, "devices", limit=1).headers["X-Next-Cursor"]
    assert (
        get(client, (make_account("mallory"), org[1]), "devices", cursor=cursor).status_code == 404
    )


def test_cursor_holds_only_positions(client, org, admin_engine):
    for name in ("secret-project-a", "secret-project-b"):
        add_device(admin_engine, org[1], name=name, high=1)

    def decoded(path):
        payload = get(client, org, path, limit=1).headers["X-Next-Cursor"].split(".")[0]
        return json.loads(urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))

    timestamp, row_id = decoded("devices")
    assert timestamp == TIED and uuid.UUID(row_id)
    risks, findings, row_id = decoded("exposure/devices")  # counts, never the name
    assert (risks, findings) == ("0", "-1") and uuid.UUID(row_id)


@pytest.mark.parametrize("path", PATHS)
def test_limit_bounds(client, org, path):
    for limit in (0, -1, 201, "many"):
        assert get(client, org, path, limit=limit).status_code == 422, limit
    for limit in (1, 200):
        assert get(client, org, path, limit=limit).status_code == 200


@pytest.mark.parametrize("path", PATHS)
def test_query_count_does_not_grow_with_the_page(client, org, admin_engine, app_engine, path):
    fill(admin_engine, org, path, 12)
    statements: list[str] = []

    def count(conn, cursor, statement, *args):
        statements.append(statement)

    def measure(**params) -> int:
        statements.clear()
        event.listen(app_engine, "before_cursor_execute", count)
        try:
            assert get(client, org, path, **params).status_code == 200
        finally:
            event.remove(app_engine, "before_cursor_execute", count)
        return len(statements)

    assert measure(limit=2) == measure(limit=10) == measure(limit=200)
    cursor = get(client, org, path, limit=2).headers["X-Next-Cursor"]
    # The exposure cursor reads its device's name back: one more query, whatever the size.
    assert measure(limit=2, cursor=cursor) == measure(limit=9, cursor=cursor) <= 10


def test_related_data_is_read_for_the_page_only(client, org, admin_engine, app_engine):
    fill(admin_engine, org, "cloud-accounts", 6)
    fill(admin_engine, org, "devices", 6)
    sent: list[tuple[str, dict]] = []

    def record(conn, cursor, statement, parameters, *args):
        sent.append((statement, parameters))

    for path, table, queries in (
        ("cloud-accounts", "scan_jobs", 1),
        ("exposure/devices", "device_upload_batches", 1),
    ):
        sent.clear()
        event.listen(app_engine, "before_cursor_execute", record)
        try:
            page = get(client, org, path, limit=2).json()
        finally:
            event.remove(app_engine, "before_cursor_execute", record)
        related = [p for s, p in sent if f"FROM {table}" in s]
        assert len(related) == queries
        bound = {str(v) for v in related[0].values()}
        others = {_id(path, r) for r in get(client, org, path).json()} - {
            _id(path, r) for r in page
        }
        assert {_id(path, r) for r in page} <= bound and not others & bound
        if path == "cloud-accounts":
            assert all(a["last_scan"] is not None for a in page)


def test_next_cursor_is_readable_across_origins(client):
    r = client.get("/health", headers={"Origin": "http://localhost:3000"})
    assert r.headers["access-control-expose-headers"] == "X-Next-Cursor"
