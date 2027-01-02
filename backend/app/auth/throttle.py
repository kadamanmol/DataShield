"""Limits on sign-in and registration attempts.

Sign-in is limited mainly per email, because the dashboard's proxy makes every dashboard user
share one client address; the per-address limit is only a loose ceiling. Each attempt is counted
BEFORE the password check (so parallel guesses cannot slip past the limit) and given back when
it succeeds, which leaves only failures counted. Nothing here looks at whether the account
exists, so a 429 says nothing about that.

Counters live in Redis as fixed windows that start at the first attempt. Without Redis, a small
per-process table is used instead: weaker with several API processes, but never "no limit" and
never a lockout of everybody.
"""

import hashlib
import hmac
import logging
import math
import threading
import time
from functools import lru_cache
from itertools import islice

import redis
from fastapi import HTTPException, Request
from redis.backoff import NoBackoff
from redis.retry import Retry

from app.config import get_settings

log = logging.getLogger("datashield.auth")

IP_WINDOW_SECONDS = 60
REDIS_RETRY_SECONDS = 10  # after an error, use the local table this long before trying again
LOCAL_MAX_KEYS = 10_000

# One atomic step, so a key can never be left without an expiry (PTTL < 0 also repairs one).
_HIT = """
local n = redis.call('INCR', KEYS[1])
if redis.call('PTTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return {n, redis.call('PTTL', KEYS[1])}
"""
# Never creates a key or goes below zero when the window ended or was cleared meanwhile.
_GIVE_BACK = """
if tonumber(redis.call('GET', KEYS[1]) or '0') > 0 then return redis.call('DECR', KEYS[1]) end
return 0
"""


class _LocalCounters:
    """Bounded in-process copy of the Redis counters."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[int, float]] = {}  # key -> (count, window end)

    def hit(self, key: str, window: int) -> tuple[int, float]:
        now = time.monotonic()
        with self._lock:
            count, end = self._entries.get(key, (0, 0.0))
            if end <= now:
                self._entries.pop(key, None)
                self._make_room(now)
                count, end = 0, now + window
            self._entries[key] = (count + 1, end)
            return count + 1, end - now

    def give_back(self, key: str) -> None:
        with self._lock:
            count, end = self._entries.get(key, (0, 0.0))
            if count > 1:
                self._entries[key] = (count - 1, end)
            else:
                self._entries.pop(key, None)

    def clear(self, key: str) -> None:
        with self._lock:
            self._entries.pop(key, None)

    def _make_room(self, now: float) -> None:
        if len(self._entries) < LOCAL_MAX_KEYS:
            return
        self._entries = {k: v for k, v in self._entries.items() if v[1] > now}
        if len(self._entries) >= LOCAL_MAX_KEYS:  # all live: drop the oldest tenth
            for key in list(islice(self._entries, max(1, LOCAL_MAX_KEYS // 10))):
                del self._entries[key]


_local = _LocalCounters()
_redis_retry_at = 0.0


@lru_cache(maxsize=1)
def _client(url: str) -> redis.Redis:
    return redis.Redis.from_url(
        url, socket_connect_timeout=1, socket_timeout=1, retry=Retry(NoBackoff(), 1)
    )


def _try_redis(call):
    """The result of `call(client)`, or None when Redis is not configured or not answering."""
    global _redis_retry_at
    url = get_settings().redis_url
    if not url or time.monotonic() < _redis_retry_at:
        return None
    try:
        return call(_client(url))
    except Exception as exc:
        _redis_retry_at = time.monotonic() + REDIS_RETRY_SECONDS
        log.warning("redis unavailable; limiting sign-in per process (%s)", type(exc).__name__)
        return None


def _hit(key: str, window: int) -> tuple[int, float]:
    """Count one attempt. Returns (attempts in this window, seconds until it ends)."""
    result = _try_redis(lambda r: r.eval(_HIT, 1, key, window))
    if result is None:
        return _local.hit(key, window)
    return int(result[0]), int(result[1]) / 1000


def _give_back(key: str) -> None:
    _local.give_back(key)
    _try_redis(lambda r: r.eval(_GIVE_BACK, 1, key))


def _clear(key: str) -> None:
    _local.clear(key)
    _try_redis(lambda r: r.delete(key))


def _ip_key(request: Request, bucket: str) -> str:
    # The connection's address only; X-Forwarded-For is whatever the caller typed.
    return f"ratelimit:{bucket}-ip:{request.client.host if request.client else 'unknown'}"


def _email_key(email: str) -> str:
    # Keyed hash: a copy of Redis cannot be checked against a list of addresses.
    secret = get_settings().jwt_secret.get_secret_value().encode()
    return f"ratelimit:login-email:{hmac.new(secret, email.encode(), hashlib.sha256).hexdigest()}"


def _too_many(what: str, wait: float) -> HTTPException:
    seconds = max(1, math.ceil(wait))
    minutes = math.ceil(seconds / 60)
    when = "1 minute" if minutes == 1 else f"{minutes} minutes"
    return HTTPException(
        429,
        f"Too many {what} attempts. Please try again in {when}.",
        headers={"Retry-After": str(seconds)},
    )


class LoginAttempt:
    """One counted sign-in attempt. It stays counted unless `succeeded` or `cancel` is called."""

    def __init__(self, request: Request, email: str) -> None:
        """`email` must be normalised exactly as for the account lookup. Raises 429."""
        s = get_settings()
        self._email = _email_key(email)
        self._ip = _ip_key(request, "login")
        count, wait = _hit(self._email, s.login_failure_window_seconds)
        if count > s.login_max_failures_per_email:
            # Not counted against the address: one locked account must not use up the
            # ceiling that all dashboard users share.
            log.info("login limited scope=email")
            raise _too_many("sign-in", wait)
        count, wait = _hit(self._ip, IP_WINDOW_SECONDS)
        if count > s.login_max_failures_per_ip_per_minute:
            _give_back(self._email)
            log.warning("login limited scope=ip")
            raise _too_many("sign-in", wait)

    def succeeded(self) -> None:
        _clear(self._email)
        _give_back(self._ip)

    def cancel(self) -> None:
        """The password was never judged (for example, the database is down)."""
        _give_back(self._email)
        _give_back(self._ip)


def limit_registration(request: Request) -> None:
    """Counts every attempt, since each one costs a password hash. Raises 429."""
    count, wait = _hit(_ip_key(request, "register"), IP_WINDOW_SECONDS)
    if count > get_settings().register_rate_limit_per_minute:
        log.warning("registration limited scope=ip")
        raise _too_many("registration", wait)
