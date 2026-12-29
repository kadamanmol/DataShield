"""Fixed-window request limits in Redis for endpoints that accept calls without a user login.

Fails open (logs) when Redis is not configured or unreachable, so an outage of the cache never
locks every device out; the enrollment token itself is still a 256-bit secret.
"""

import logging
import time

from fastapi import HTTPException, Request

from app.config import get_settings

log = logging.getLogger("datashield.ratelimit")


def _client():
    url = get_settings().redis_url
    if not url:
        return None
    import redis

    return redis.Redis.from_url(url, socket_connect_timeout=1, socket_timeout=1)


def enforce(request: Request, bucket: str, limit_per_minute: int) -> None:
    client = _client()
    if client is None:
        return
    ip = request.client.host if request.client else "unknown"
    key = f"ratelimit:{bucket}:{ip}:{int(time.time() // 60)}"
    try:
        count = client.incr(key)
        if count == 1:
            client.expire(key, 120)
    except Exception:
        log.warning("rate limiter unavailable; allowing request bucket=%s", bucket)
        return
    if count > limit_per_minute:
        raise HTTPException(429, "Too many requests", headers={"Retry-After": "60"})
