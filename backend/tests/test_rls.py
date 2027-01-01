"""Database-level isolation, independent of API code. Every query here runs as the restricted
application role, exactly as the API does, so these tests prove RLS itself holds even if a
handler forgot to filter by tenant."""

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError


def _ctx(conn, org=None, user=None):
    if org:
        conn.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": str(org)})
    if user:
        conn.execute(text("SELECT set_config('app.current_user_id', :v, true)"), {"v": str(user)})


def _scalar(engine, sql, org=None, user=None, **params):
    with engine.begin() as conn:
        _ctx(conn, org, user)
        return conn.execute(text(sql), params).scalar()


@pytest.fixture
def tenants(client, make_account, make_org):
    alice, mallory, carol = make_account("alice"), make_account("mallory"), make_account("carol")
    a, m, c = make_org(alice, "A Co"), make_org(mallory, "M Co"), make_org(carol, "C Co")
    r = client.post(
        f"/v1/organizations/{c['id']}/members",
        json={"email": alice.email, "role": "viewer"},
        headers=carol.headers,
    )
    assert r.status_code == 201
    return dict(alice=alice, mallory=mallory, carol=carol, a=a["id"], m=m["id"], c=c["id"])


def test_app_role_cannot_bypass_rls(app_engine):
    row = _scalar(
        app_engine, "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user"
    )
    assert row is False
    assert _scalar(app_engine, "SELECT current_user") == "datashield_app"


@pytest.mark.parametrize(
    "table",
    [
        "organizations",
        "memberships",
        "audit_logs",
        "devices",
        "device_enrollment_tokens",
        "device_credentials",
        "assets",
        "accessors",
        "access_edges",
        "findings",
        "device_upload_batches",
        "device_token_uses",
        "cloud_accounts",
        "scan_jobs",
        "mcp_events",
        "remediations",
        "remediation_events",
    ],
)
def test_no_context_means_no_rows(app_engine, tenants, table):
    assert _scalar(app_engine, f"SELECT count(*) FROM {table}") == 0  # noqa: S608


def test_org_context_exposes_only_that_org(app_engine, tenants):
    a = tenants["a"]
    assert _scalar(app_engine, "SELECT count(*) FROM organizations", org=a) == 1
    assert (
        _scalar(
            app_engine, "SELECT count(*) FROM memberships WHERE organization_id <> :o", org=a, o=a
        )
        == 0
    )
    assert (
        _scalar(
            app_engine, "SELECT count(*) FROM audit_logs WHERE organization_id <> :o", org=a, o=a
        )
        == 0
    )
    assert _scalar(app_engine, "SELECT count(*) FROM audit_logs", org=a) >= 1


def test_user_context_sees_only_own_memberships_and_orgs(app_engine, tenants):
    alice = tenants["alice"].id  # owner of A, viewer in C
    assert _scalar(app_engine, "SELECT count(*) FROM memberships", user=alice) == 2
    assert _scalar(app_engine, "SELECT count(*) FROM organizations", user=alice) == 2
    # Carol's own membership row in C is invisible to Alice (user context grants "own rows" only)
    assert (
        _scalar(
            app_engine,
            "SELECT count(*) FROM memberships WHERE user_id = :u",
            user=alice,
            u=tenants["carol"].id,
        )
        == 0
    )


def test_context_does_not_leak_across_pooled_transactions(app_engine, tenants):
    assert _scalar(app_engine, "SELECT count(*) FROM organizations", org=tenants["a"]) == 1
    for _ in range(3):  # subsequent transactions reuse pooled connections
        assert _scalar(app_engine, "SELECT count(*) FROM organizations") == 0
        assert _scalar(app_engine, "SELECT current_setting('app.current_org_id', true)") in (
            None,
            "",
        )


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO audit_logs (organization_id, action) VALUES (:other, 'forged')",
        "INSERT INTO memberships (organization_id, user_id, role) VALUES (:other, :me, 'owner')",
        "INSERT INTO organizations (id, name, slug) VALUES (:other, 'hijack', 'hijack-slug')",
    ],
)
def test_cross_tenant_writes_are_rejected(app_engine, tenants, sql):
    with pytest.raises(DBAPIError, match="row-level security|duplicate key"):
        with app_engine.begin() as conn:
            _ctx(conn, org=tenants["a"])
            conn.execute(text(sql), {"other": tenants["m"], "me": tenants["alice"].id})


def test_insert_without_any_context_is_rejected(app_engine):
    with pytest.raises(DBAPIError, match="row-level security"):
        with app_engine.begin() as conn:
            conn.execute(
                text("INSERT INTO organizations (name, slug) VALUES ('x', 'no-context-slug')")
            )


def test_cross_tenant_update_and_delete_touch_nothing(app_engine, admin_engine, tenants):
    a, m = tenants["a"], tenants["m"]
    with app_engine.begin() as conn:
        _ctx(conn, org=a)
        assert (
            conn.execute(
                text("UPDATE organizations SET name = 'pwned' WHERE id = :m"), {"m": m}
            ).rowcount
            == 0
        )
        assert (
            conn.execute(
                text("UPDATE memberships SET role = 'viewer' WHERE organization_id = :m"), {"m": m}
            ).rowcount
            == 0
        )
        assert (
            conn.execute(
                text("DELETE FROM memberships WHERE organization_id = :m"), {"m": m}
            ).rowcount
            == 0
        )
    with admin_engine.connect() as conn:
        assert (
            conn.execute(text("SELECT name FROM organizations WHERE id = :m"), {"m": m}).scalar()
            == "M Co"
        )
        assert (
            conn.execute(
                text("SELECT count(*) FROM memberships WHERE organization_id = :m"), {"m": m}
            ).scalar()
            == 1
        )


def test_app_role_has_no_destructive_privileges(app_engine, tenants):
    for sql in (
        "DELETE FROM users",
        "DELETE FROM organizations",
        "UPDATE audit_logs SET action = 'x'",
        "DELETE FROM audit_logs",
        "TRUNCATE audit_logs",
    ):
        with pytest.raises(DBAPIError, match="permission denied"):
            with app_engine.begin() as conn:
                _ctx(conn, org=tenants["a"])
                conn.execute(text(sql))


@pytest.mark.parametrize(
    "sql",
    ["UPDATE audit_logs SET action = 'tampered'", "DELETE FROM audit_logs", "TRUNCATE audit_logs"],
)
def test_audit_log_is_append_only_even_for_the_owner_role(admin_engine, tenants, sql):
    with pytest.raises(DBAPIError, match="append-only"):
        with admin_engine.begin() as conn:
            conn.execute(text(sql))


def test_every_tenant_owned_table_has_forced_rls(admin_engine):
    """Guardrail for future phases: any table with an organization_id column (or the tenant
    tables themselves) MUST have RLS enabled AND forced, or this test fails CI."""
    with admin_engine.connect() as conn:
        rows = conn.execute(
            text("""
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind = 'r'
              AND (c.relname IN ('organizations', 'memberships')
                   OR EXISTS (SELECT 1 FROM information_schema.columns k
                              WHERE k.table_schema = 'public' AND k.table_name = c.relname
                                AND k.column_name = 'organization_id'))
        """)
        ).all()
    names = {r.relname for r in rows}
    assert {"organizations", "memberships", "audit_logs"} <= names
    unprotected = [r.relname for r in rows if not (r.relrowsecurity and r.relforcerowsecurity)]
    assert unprotected == [], f"tenant tables without forced RLS: {unprotected}"
