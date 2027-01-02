"""Limits on sign-in and registration (app.auth.throttle), against real Redis and without it."""

import logging
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
import redis

from app.auth import router as auth_router
from app.auth import throttle
from app.config import get_settings
from tests.conftest import PASSWORD

WRONG = "wrong-password-123"
DEAD_REDIS = "redis://127.0.0.1:1/0"


def _wipe():
    r = redis.Redis.from_url(get_settings().redis_url)
    for pattern in ("ratelimit:login-*", "ratelimit:register-*"):
        for k in r.scan_iter(pattern):
            r.delete(k)


@pytest.fixture(autouse=True)
def limits(monkeypatch):
    """Low limits, clean counters, and no leftovers for the other tests."""
    s = get_settings()
    _wipe()
    monkeypatch.setattr(s, "login_max_failures_per_email", 3)
    monkeypatch.setattr(throttle, "_local", throttle._LocalCounters())
    monkeypatch.setattr(throttle, "_redis_retry_at", 0.0)
    yield s
    monkeypatch.undo()
    _wipe()


@pytest.fixture
def r():
    return redis.Redis.from_url(get_settings().redis_url)


@pytest.fixture(params=["redis", "redis down", "no redis"])
def backend(request, limits, monkeypatch):
    """Run a test with Redis, with an unreachable one, and with none configured."""
    if request.param != "redis":
        url = DEAD_REDIS if request.param == "redis down" else None
        monkeypatch.setattr(limits, "redis_url", url)
    return request.param


def login(client, email, password=WRONG, **kw):
    return client.post("/v1/auth/login", json={"email": email, "password": password}, **kw)


def unknown() -> str:
    return f"nobody-{uuid.uuid4().hex[:12]}@example.com"


def test_limit_blocks_even_the_right_password(client, make_account, backend):
    acct = make_account()
    assert [login(client, acct.email).status_code for _ in range(4)] == [401, 401, 401, 429]
    blocked = login(client, acct.email, PASSWORD)
    assert blocked.status_code == 429
    assert 1 <= int(blocked.headers["Retry-After"]) <= 300
    error = blocked.json()["error"]
    assert error["code"] == "rate_limited" and error["request_id"]
    assert error["message"] == "Too many sign-in attempts. Please try again in 5 minutes."


def test_window_expiry_unlocks_and_blocked_tries_do_not_extend_it(
    client, make_account, limits, monkeypatch, backend
):
    acct = make_account()
    monkeypatch.setattr(limits, "login_failure_window_seconds", 3)
    start = time.monotonic()
    for _ in range(3):
        login(client, acct.email)
    blocked = login(client, acct.email)
    assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) <= 3
    time.sleep(1.5)
    assert login(client, acct.email).status_code == 429
    time.sleep(max(0, start + 3.5 - time.monotonic()))
    assert login(client, acct.email, PASSWORD).status_code == 200


def test_success_clears_the_count_and_successes_never_add_up(client, make_account, backend):
    acct = make_account()
    for _ in range(3):
        assert [login(client, acct.email).status_code for _ in range(2)] == [401, 401]
        assert login(client, acct.email, PASSWORD).status_code == 200
    assert [login(client, acct.email, PASSWORD).status_code for _ in range(5)] == [200] * 5


def test_unknown_email_is_limited_identically(client, make_account, backend):
    def trace(email):
        out = []
        for _ in range(5):
            resp = login(client, email, headers={"X-Request-ID": "same"})
            out.append((resp.status_code, resp.content, dict(resp.headers)))
        return out

    # Only Retry-After may differ, by the second that passed between the two calls.
    known, missing = trace(make_account().email), trace(unknown())
    for a, b in zip(known, missing, strict=True):
        wait_a, wait_b = a[2].pop("retry-after", "0"), b[2].pop("retry-after", "0")
        assert abs(int(wait_a) - int(wait_b)) <= 2
        assert (wait_a == "0") == (wait_b == "0")
    assert known == missing
    assert [t[0] for t in missing] == [401, 401, 401, 429, 429]


def test_emails_are_isolated_and_case_does_not_dodge_the_limit(client, make_account, backend):
    a, b = make_account(), make_account()
    login(client, a.email.upper())
    login(client, a.email.title())
    login(client, a.email)
    assert login(client, a.email).status_code == 429
    assert login(client, b.email, PASSWORD).status_code == 200


def test_blocked_attempts_skip_the_password_hash(client, monkeypatch):
    calls = []
    real = auth_router.verify_password
    monkeypatch.setattr(
        auth_router, "verify_password", lambda h, p: (calls.append(1), real(h, p))[1]
    )
    email = unknown()
    for _ in range(6):
        login(client, email)
    assert len(calls) == 3  # unknown emails still cost one hash each, like known ones


def test_loose_address_ceiling(client, make_account, limits, monkeypatch, backend):
    acct = make_account()
    monkeypatch.setattr(limits, "login_max_failures_per_ip_per_minute", 4)
    # Successes are given back, so normal use never reaches the ceiling.
    assert {login(client, acct.email, PASSWORD).status_code for _ in range(8)} == {200}
    assert [login(client, unknown()).status_code for _ in range(5)] == [401] * 4 + [429]
    # A made-up X-Forwarded-For does not buy a fresh address.
    resp = login(client, acct.email, PASSWORD, headers={"X-Forwarded-For": "203.0.113.9"})
    assert resp.status_code == 429 and 1 <= int(resp.headers["Retry-After"]) <= 60
    assert "1 minute." in resp.json()["error"]["message"]


def test_address_ceiling_does_not_use_up_the_email_allowance(
    client, make_account, limits, monkeypatch, backend
):
    acct = make_account()
    monkeypatch.setattr(limits, "login_max_failures_per_ip_per_minute", 1)
    login(client, unknown())
    assert {login(client, acct.email, PASSWORD).status_code for _ in range(6)} == {429}
    monkeypatch.setattr(limits, "login_max_failures_per_ip_per_minute", 1000)
    assert login(client, acct.email, PASSWORD).status_code == 200


def test_one_locked_email_does_not_use_up_the_address_ceiling(
    client, make_account, limits, monkeypatch, backend
):
    acct, target = make_account(), unknown()
    monkeypatch.setattr(limits, "login_max_failures_per_ip_per_minute", 5)
    for _ in range(12):
        login(client, target)
    assert login(client, acct.email, PASSWORD).status_code == 200


def test_parallel_guesses_cannot_pass_the_limit(client, backend):
    email = unknown()
    with ThreadPoolExecutor(12) as pool:
        codes = list(pool.map(lambda _: login(client, email).status_code, range(12)))
    assert sorted(codes) == [401] * 3 + [429] * 9


def test_keys_hide_the_email_and_always_expire(client, r):
    email = unknown()
    login(client, email)
    keys = [k.decode() for k in r.scan_iter("ratelimit:login-*")]
    assert len(keys) == 2 and not any("nobody" in k or "@" in k for k in keys)
    assert all(0 < r.ttl(k) <= 300 for k in keys)
    # A key that somehow lost its expiry gets one back instead of locking forever.
    key = throttle._email_key(email)
    r.persist(key)
    login(client, email)
    assert 0 < r.ttl(key) <= 300


def test_giving_back_after_the_window_leaves_no_key(r):
    throttle._give_back("ratelimit:login-ip:gone")
    assert not r.exists("ratelimit:login-ip:gone")


def test_server_error_is_not_counted_as_a_failure(client, make_account, monkeypatch, backend):
    acct = make_account()

    def boom(*_):
        raise RuntimeError("database down")

    with monkeypatch.context() as m:
        m.setattr(auth_router, "verify_password", boom)
        assert {login(client, acct.email).status_code for _ in range(5)} == {500}
    assert login(client, acct.email, PASSWORD).status_code == 200


def test_redis_outage_mid_window_falls_back_then_recovers(
    client, make_account, limits, monkeypatch, caplog
):
    acct, good_url = make_account(), limits.redis_url
    with caplog.at_level(logging.INFO):
        monkeypatch.setattr(limits, "redis_url", DEAD_REDIS)
        assert login(client, acct.email).status_code == 401
        login(client, acct.email)
    # One warning, then Redis is left alone for a while instead of slowing every sign-in.
    assert sum("redis unavailable" in m for m in caplog.messages) == 1
    monkeypatch.setattr(limits, "redis_url", good_url)
    monkeypatch.setattr(throttle, "_redis_retry_at", 0.0)
    assert [login(client, acct.email).status_code for _ in range(4)] == [401, 401, 401, 429]


def test_local_table_stays_bounded(monkeypatch):
    monkeypatch.setattr(throttle, "LOCAL_MAX_KEYS", 50)
    table = throttle._LocalCounters()
    for i in range(500):
        table.hit(f"k{i}", 60)
    assert len(table._entries) <= 50
    assert table.hit("k499", 60)[0] == 2  # the newest survive


def test_nothing_logs_the_email_or_password(client, make_account, caplog, backend):
    acct = make_account()
    with caplog.at_level(logging.DEBUG):
        for _ in range(5):
            login(client, acct.email)
    assert "login limited scope=email" in caplog.text
    assert acct.email not in caplog.text and WRONG not in caplog.text


def test_registration_is_limited_per_address(client, limits, monkeypatch, backend):
    monkeypatch.setattr(limits, "register_rate_limit_per_minute", 2)

    def register():
        return client.post("/v1/auth/register", json={"email": unknown(), "password": PASSWORD})

    assert [register().status_code for _ in range(2)] == [201, 201]
    blocked = register()
    assert blocked.status_code == 429 and 1 <= int(blocked.headers["Retry-After"]) <= 60
    assert blocked.json()["error"]["message"].startswith("Too many registration attempts.")


def test_closed_registration_answers_403(client, limits, monkeypatch):
    monkeypatch.setattr(limits, "allow_self_registration", False)
    resp = client.post("/v1/auth/register", json={"email": unknown(), "password": PASSWORD})
    assert resp.status_code == 403
