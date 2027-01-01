"""A small cache of explanations keyed by their facts (the same facts give the same text for
every organization). In memory per process, and in Redis too when it is configured."""

import hashlib
import json
import logging
from collections import OrderedDict
from typing import Any

log = logging.getLogger(__name__)

TTL_SECONDS = 30 * 24 * 3600


class ExplanationCache:
    def __init__(self, redis: Any | None = None, max_items: int = 4096):
        self.redis = redis
        self.max_items = max_items
        self._mem: OrderedDict[str, tuple[str, list[str], str]] = OrderedDict()

    @staticmethod
    def _key(namespace: str, facts_key: str) -> str:
        digest = hashlib.sha256(f"{namespace}|{facts_key}".encode()).hexdigest()
        return f"ds:explain:{digest}"

    def get(self, namespace: str, facts_key: str) -> tuple[str, list[str], str] | None:
        k = self._key(namespace, facts_key)
        if k in self._mem:
            self._mem.move_to_end(k)
            return self._mem[k]
        if self.redis is not None:
            try:
                raw = self.redis.get(k)
            except Exception:  # noqa: BLE001 - the cache is optional
                log.info("explain: cache read failed")
                return None
            if raw:
                try:
                    v = json.loads(raw)
                    item = (str(v["why"]), [str(x) for x in v["fixes"]], str(v["source"]))
                except (ValueError, KeyError, TypeError):
                    return None
                self._remember(k, item)
                return item
        return None

    def put(self, namespace: str, facts_key: str, why: str, fixes: list[str], source: str) -> None:
        k = self._key(namespace, facts_key)
        self._remember(k, (why, fixes, source))
        if self.redis is not None:
            try:
                self.redis.set(
                    k, json.dumps({"why": why, "fixes": fixes, "source": source}), ex=TTL_SECONDS
                )
            except Exception:  # noqa: BLE001
                log.info("explain: cache write failed")

    def _remember(self, k: str, item: tuple[str, list[str], str]) -> None:
        self._mem[k] = item
        self._mem.move_to_end(k)
        while len(self._mem) > self.max_items:
            self._mem.popitem(last=False)
