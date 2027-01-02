"""Retention of MCP proxy events (migration 0011, app.devices.mcp_events_retention) on real
PostgreSQL: what delete_old_mcp_events() deletes and for whom, the floor, batches, two cleanups
at once, and the worker loop and --cleanup-once command that run it."""

import logging
import os
import signal
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from alembic import command
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from app.cloud import worker
from app.config import MIN_MCP_EVENTS_RETENTION_DAYS, get_settings
from app.database.session import get_sessionmaker
from app.devices import mcp_events_retention as retention
from app.devices.mcp_activity import COUNTS_WINDOW
from app.rules.ai_mcp import WINDOW_DAYS
from tests.conftest import ADMIN_BASE, alembic_config, recreate_database
from tests.test_mcp_events import activity, ago, enroll, ev, mcp_risks, risks, rows, scan, send

CALL = text("SELECT delete_old_mcp_events(:days, :limit)")


@pytest.fixture(autouse=True)
def only_this_tests_events(admin_engine):
    """The cleanup crosses tenants and the database is shared: start without other events."""
    with admin_engine.begin() as c:
        c.execute(text("DELETE FROM mcp_events"))
    yield
    with admin_engine.begin() as c:
        c.execute(text("DELETE FROM mcp_events"))


@pytest.fixture
def org(client, make_account, make_org):
    owner = make_account("owner")
    return owner, make_org(owner, "Retention Co")["id"]


@pytest.fixture
def agent(client, org):
    a = enroll(client, *org)
    scan(client, a)
    return a


def store(client, engine, agent, *received_days_ago: float) -> list[str]:
    """Upload one event per age, then move it that many days into the past. Returns the ids."""
    events = [ev() for _ in received_days_ago]
    assert send(client, agent, events) == len(events)
    with engine.begin() as c:
        for e, days in zip(events, received_days_ago, strict=True):
            c.execute(
                text(
                    "UPDATE mcp_events SET received_at = now() - make_interval(secs => :s), "
                    "at = now() - make_interval(secs => :s) - interval '5 minutes' WHERE id = :i"
                ),
                {"s": days * 86400, "i": e["id"]},
            )
    return [e["id"] for e in events]


def kept(engine) -> set[str]:
    return {str(r["id"]) for r in rows(engine, "SELECT id FROM mcp_events")}


def call(engine, days, limit=1000) -> int:
    with engine.begin() as c:
        return c.execute(CALL, {"days": days, "limit": limit}).scalar_one()


# ---------------------------------------------------------------- what is deleted


def test_old_events_go_and_recent_ones_stay(client, agent, admin_engine):
    _, recent, today = store(client, admin_engine, agent, 181, 179, 0)
    assert get_settings().mcp_events_retention_days == 180  # the default
    assert retention.cleanup() == 1
    assert kept(admin_engine) == {recent, today}
    assert retention.cleanup() == 0


def test_every_tenant_is_cleaned(client, agent, admin_engine, make_account, make_org):
    other = make_account("other")
    agent_b = enroll(client, other, make_org(other, "Other Co")["id"])
    _, a = store(client, admin_engine, agent, 200, 10)
    _, b = store(client, admin_engine, agent_b, 300, 20)
    assert retention.cleanup() == 2
    assert kept(admin_engine) == {a, b}


@pytest.mark.parametrize("days", [1, 30, 44, 45])
def test_the_function_itself_enforces_the_floor(client, agent, admin_engine, app_engine, days):
    """Also proves the floor in the SQL is MIN_MCP_EVENTS_RETENTION_DAYS."""
    floor = MIN_MCP_EVENTS_RETENTION_DAYS
    inside, _ = store(client, admin_engine, agent, floor - 0.1, floor + 0.1)
    assert call(app_engine, days) == 1
    assert kept(admin_engine) == {inside}


def test_the_floor_is_longer_than_every_window():
    assert MIN_MCP_EVENTS_RETENTION_DAYS > max(WINDOW_DAYS, COUNTS_WINDOW.days)


@pytest.mark.parametrize("days", [0, -1, None])
def test_zero_negative_or_null_days_delete_nothing(client, agent, admin_engine, app_engine, days):
    (old,) = store(client, admin_engine, agent, 5000)
    assert call(app_engine, days) == 0
    assert kept(admin_engine) == {old}


def test_zero_in_the_settings_keeps_everything(client, agent, admin_engine, monkeypatch):
    (old,) = store(client, admin_engine, agent, 5000)
    monkeypatch.setattr(get_settings(), "mcp_events_retention_days", 0)
    assert retention.cleanup() == 0
    assert kept(admin_engine) == {old}


def test_age_is_the_servers_time_not_the_devices(client, agent, admin_engine):
    """A device clock years behind (or a long offline queue) does not lose its events."""
    late = ev(at=ago(days=4000))
    send(client, agent, [late])
    assert retention.cleanup() == 0
    assert kept(admin_engine) == {late["id"]}


def test_a_batch_is_bounded_and_takes_the_oldest(client, agent, admin_engine, app_engine):
    ids = store(client, admin_engine, agent, 200, 205, 203, 204, 201)
    assert call(app_engine, 180, limit=2) == 2
    assert kept(admin_engine) == {ids[0], ids[2], ids[4]}
    maker = get_sessionmaker()
    assert retention.cleanup(maker=maker, limit=1, max_batches=2) == 2
    assert kept(admin_engine) == {ids[0]}


def test_cleanup_runs_batches_until_none_are_left(client, agent, admin_engine, monkeypatch, caplog):
    store(client, admin_engine, agent, *([200] * 5), 1)
    batches = []
    real = retention.delete_batch
    monkeypatch.setattr(retention, "delete_batch", lambda *a: batches.append(n := real(*a)) or n)
    with caplog.at_level(logging.INFO, logger=retention.log.name):
        assert retention.cleanup(limit=2) == 5
    assert batches == [2, 2, 1]
    # Counts only.
    assert [r.getMessage() for r in caplog.records] == [
        "deleted 5 MCP event(s) received over 180 days ago"
    ]


# ---------------------------------------------------------------- two at once


def test_a_second_cleanup_skips_locked_rows(client, agent, admin_engine, app_engine):
    store(client, admin_engine, agent, 200, 201, 202)
    with app_engine.connect() as first:
        assert first.execute(CALL, {"days": 180, "limit": 2}).scalar_one() == 2
        # The first has not committed: the second takes the other row and does not wait.
        with app_engine.begin() as second:
            second.execute(text("SET LOCAL lock_timeout = '2s'"))
            assert second.execute(CALL, {"days": 180, "limit": 10}).scalar_one() == 1
        first.commit()
    assert kept(admin_engine) == set()


def test_concurrent_cleanups_delete_each_event_once(client, agent, admin_engine):
    recent = store(client, admin_engine, agent, *([200] * 60), 1)[-1]
    with ThreadPoolExecutor(max_workers=2) as pool:
        done = [pool.submit(retention.cleanup, limit=5) for _ in range(2)]
        assert sum(f.result(timeout=30) for f in done) == 60
    assert kept(admin_engine) == {recent}


# ---------------------------------------------------------------- privileges


def test_app_role_still_cannot_delete_directly(client, org, agent, admin_engine, app_engine):
    (old,) = store(client, admin_engine, agent, 400)
    with pytest.raises(DBAPIError, match="permission denied"):
        with app_engine.begin() as c:
            c.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": org[1]})
            c.execute(text("DELETE FROM mcp_events"))
    assert kept(admin_engine) == {old}


def test_only_the_app_role_may_call_the_function(admin_engine):
    (fn,) = rows(
        admin_engine,
        "SELECT p.prosecdef, p.proconfig, pg_get_userbyid(p.proowner) AS owner, "
        "pg_get_userbyid(c.relowner) AS table_owner, "
        "(SELECT array_agg(CASE a.grantee WHEN 0 THEN 'PUBLIC' "
        "   ELSE pg_get_userbyid(a.grantee)::text END) "
        "   FROM aclexplode(p.proacl) a WHERE a.privilege_type = 'EXECUTE') AS callers "
        "FROM pg_proc p, pg_class c "
        "WHERE p.proname = 'delete_old_mcp_events' AND c.oid = 'public.mcp_events'::regclass",
    )
    assert fn["prosecdef"] is True
    assert fn["proconfig"] == ["search_path=pg_catalog, public, pg_temp"]
    assert fn["owner"] == fn["table_owner"]
    assert set(fn["callers"]) == {fn["owner"], "datashield_app"}


def test_it_works_when_the_owner_is_not_a_superuser(client, agent, admin_engine):
    """The test owner is a superuser, which skips RLS. With an ordinary owner the three
    retention policies must be enough, and still let it change no event. Rolled back."""
    store(client, admin_engine, agent, 400, 1)
    role = f"ret_owner_{uuid.uuid4().hex[:8]}"
    with admin_engine.connect() as c:
        c.execute(text(f"CREATE ROLE {role} NOSUPERUSER NOBYPASSRLS"))
        c.execute(text(f"GRANT USAGE, CREATE ON SCHEMA public TO {role}"))
        c.execute(text(f"ALTER TABLE mcp_events OWNER TO {role}"))
        c.execute(text(f"ALTER FUNCTION delete_old_mcp_events(integer, integer) OWNER TO {role}"))
        for p in ("select", "lock", "delete"):
            c.execute(text(f"ALTER POLICY mcp_events_retention_{p} ON mcp_events TO {role}"))
        c.execute(text("SET LOCAL ROLE datashield_app"))
        assert c.execute(CALL, {"days": 180, "limit": 10}).scalar_one() == 1
        c.execute(text("RESET ROLE"))
        c.execute(text(f"SET LOCAL ROLE {role}"))
        with pytest.raises(DBAPIError, match="row-level security"):
            c.execute(text("UPDATE mcp_events SET action = 'redacted'"))
        c.rollback()


def test_a_callers_temporary_table_is_not_used(client, agent, admin_engine, app_engine):
    store(client, admin_engine, agent, 400)
    with app_engine.connect() as c:
        c.execute(text("CREATE TEMP TABLE mcp_events (received_at timestamptz) ON COMMIT DROP"))
        assert c.execute(CALL, {"days": 180, "limit": 10}).scalar_one() == 1
        c.rollback()


# ---------------------------------------------------------------- what the dashboard shows


def test_risks_and_activity_do_not_change(client, org, agent, admin_engine):
    """Even at the shortest retention: nothing a risk or the 7-day counts read is deleted."""
    store(client, admin_engine, agent, 1, 6, 8, 29)
    send(client, agent)  # evaluate the risks on the moved events
    shown = activity(client, org, agent)
    evidence = mcp_risks(client, org, agent)[0]["evidence"]
    assert evidence["events"] == 4
    store(client, admin_engine, agent, 46, 100, 400)  # old events that no window reads
    send(client, agent)
    before = risks(client, org, agent)

    assert retention.cleanup(days=1) == 3
    assert risks(client, org, agent) == before
    assert activity(client, org, agent) == shown
    # Evaluated again after the cleanup, the risk still says the same.
    send(client, agent)
    assert mcp_risks(client, org, agent)[0]["evidence"] == evidence
    assert mcp_risks(client, org, agent)[0]["status"] == "open"


def test_a_server_without_kept_events_has_no_last_event(client, org, agent, admin_engine):
    store(client, admin_engine, agent, 400)
    retention.cleanup()
    fetch = next(s for s in activity(client, org, agent)["servers"] if s["server_name"] == "fetch")
    assert fetch["last_event_at"] is None


def test_resending_a_deleted_event_is_harmless(client, org, agent, admin_engine):
    old = ev(at=ago(days=200))
    send(client, agent, [old])
    with admin_engine.begin() as c:
        c.execute(text("UPDATE mcp_events SET received_at = at"))
    assert retention.cleanup() == 1
    assert send(client, agent, [old]) == 1  # stored again, under its own time
    assert mcp_risks(client, org, agent, "all") == []
    fetch = next(s for s in activity(client, org, agent)["servers"] if s["server_name"] == "fetch")
    assert set(fetch["events_7d"].values()) == {0}


# ---------------------------------------------------------------- the worker


def run_loop(monkeypatch, rounds: int = 2) -> list[int]:
    """The worker's main loop with a stand-in for scanning, stopped after some rounds."""
    handlers = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}
    scans: list[int] = []

    def run_once(**_):
        scans.append(1)
        if len(scans) >= rounds:
            os.kill(os.getpid(), signal.SIGTERM)
        return None

    monkeypatch.setattr(worker, "run_once", run_once)
    try:
        assert worker.main(["--poll-seconds", "0"]) == 0
    finally:
        for s, h in handlers.items():
            signal.signal(s, h)
    return scans


def test_the_worker_loop_cleans_up(client, agent, admin_engine, monkeypatch):
    _, recent = store(client, admin_engine, agent, 200, 1)
    assert len(run_loop(monkeypatch)) == 2
    assert kept(admin_engine) == {recent}


def test_a_cleanup_error_does_not_stop_scans(monkeypatch, caplog):
    def broken(*_, **__):
        raise RuntimeError("no such function")

    monkeypatch.setattr(retention, "delete_batch", broken)
    monkeypatch.setattr(worker, "CLEANUP_SECONDS", 0.0)
    assert len(run_loop(monkeypatch, rounds=3)) == 3
    assert [r.getMessage() for r in caplog.records].count("MCP events cleanup error") == 3


def test_cleanup_once_command(client, agent, admin_engine, monkeypatch):
    monkeypatch.setattr(worker, "run_once", lambda **_: pytest.fail("must not scan"))
    _, recent = store(client, admin_engine, agent, 200, 1)
    assert worker.main(["--cleanup-once"]) == 0
    assert kept(admin_engine) == {recent}


# ---------------------------------------------------------------- migration


def test_migration_0011_up_and_down():
    name = "datashield_retention_test"
    recreate_database(name)
    engine = create_engine(f"{ADMIN_BASE}/{name}")
    cfg = alembic_config()

    def run(fn, rev):
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            fn(cfg, rev)

    def state():
        with engine.connect() as c:
            return c.execute(
                text(
                    "SELECT (SELECT count(*) FROM pg_proc WHERE proname = 'delete_old_mcp_events'), "
                    "(SELECT count(*) FROM pg_policies WHERE tablename = 'mcp_events'), "
                    "(SELECT count(*) FROM pg_indexes WHERE indexname = 'ix_mcp_events_received_at')"
                )
            ).one()

    run(command.upgrade, "0011")
    assert tuple(state()) == (1, 5, 1)
    run(command.downgrade, "0011-1")
    assert tuple(state()) == (0, 2, 0)
    run(command.upgrade, "0011")
    assert tuple(state()) == (1, 5, 1)
    engine.dispose()
