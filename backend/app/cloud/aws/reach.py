"""Which IAM identities can read or write which S3 buckets, from IDENTITY policies only
("attached policy" analysis; confidence 'inferred' when stored).

- Users: their own managed and inline policies plus those of every group they are in.
  Roles: their own managed and inline policies.
- Read  = s3:GetObject on an object in the bucket, or s3:ListBucket on the bucket.
  Write = s3:PutObject or s3:DeleteObject on an object in the bucket.
  Actions match with IAM's `*` and `?` wildcards, case-insensitively, so s3:*, s3:Get*,
  s3:Put* and * all count. Resources match with the same wildcards, case-sensitively.
  NotAction and NotResource are honoured in Allow statements.
- An explicit Deny in the same identity's policies removes a matching allow when the deny
  has no Condition and covers the whole grant (the bucket ARN for ListBucket, every object
  of the bucket for the object actions). A Deny with a Condition is ignored.
- An allow that only comes from statements with a Condition is kept and marked
  conditional. A row is conditional when any access it grants (read or write) is granted
  only under a condition.

Not evaluated in v1: bucket policies, ACLs, permission boundaries, SCPs, session policies,
the contents of conditions.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from typing import Any

READ_OBJECT = "s3:GetObject"
LIST_BUCKET = "s3:ListBucket"
WRITE_OBJECT = ("s3:PutObject", "s3:DeleteObject")


@dataclass(frozen=True)
class Reach:
    principal_arn: str
    bucket_arn: str
    can_read: bool
    can_write: bool
    conditional: bool
    policy_keys: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@lru_cache(maxsize=4096)
def _glob(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    body = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern)
    return re.compile(body, re.DOTALL | (re.IGNORECASE if ignore_case else 0))


def glob_match(pattern: str, value: str, *, ignore_case: bool = False) -> bool:
    return _glob(pattern, ignore_case).fullmatch(value) is not None


def _states_after(pattern: str, prefix: str) -> set[int]:
    """Positions in `pattern` reachable after matching all of `prefix` (glob NFA)."""

    def close(states: set[int]) -> set[int]:
        out, todo = set(states), list(states)
        while todo:
            i = todo.pop()
            if i < len(pattern) and pattern[i] == "*" and i + 1 not in out:
                out.add(i + 1)
                todo.append(i + 1)
        return out

    states = close({0})
    for ch in prefix:
        nxt: set[int] = set()
        for i in states:
            if i >= len(pattern):
                continue
            p = pattern[i]
            if p == "*":
                nxt.add(i)
            elif p == "?" or p == ch:
                nxt.add(i + 1)
        states = close(nxt)
        if not states:
            break
    return states


def glob_can_extend(pattern: str, prefix: str) -> bool:
    """True when the pattern matches at least one string that starts with `prefix`."""
    return bool(_states_after(pattern, prefix))


def glob_covers_all(pattern: str, prefix: str) -> bool:
    """True when the pattern matches every string that starts with `prefix`."""
    return any(
        i < len(pattern) and set(pattern[i:]) == {"*"} for i in _states_after(pattern, prefix)
    )


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def statements(document: dict | None) -> list[dict[str, Any]]:
    if not document:
        return []
    return [s for s in _as_list(document.get("Statement")) if isinstance(s, dict)]


def _action_applies(st: dict[str, Any], action: str) -> bool:
    if "NotAction" in st:
        return not any(
            glob_match(str(p), action, ignore_case=True) for p in _as_list(st["NotAction"])
        )
    return any(glob_match(str(p), action, ignore_case=True) for p in _as_list(st.get("Action")))


def _bucket_arn_matches(st: dict[str, Any], bucket_arn: str) -> bool:
    if "NotResource" in st:
        return not any(glob_match(str(p), bucket_arn) for p in _as_list(st["NotResource"]))
    return any(glob_match(str(p), bucket_arn) for p in _as_list(st.get("Resource")))


def _objects_match(st: dict[str, Any], bucket_arn: str) -> bool:
    """Allow side: the statement reaches at least one object of the bucket."""
    prefix = bucket_arn + "/"
    if "NotResource" in st:
        return not any(glob_covers_all(str(p), prefix) for p in _as_list(st["NotResource"]))
    return any(glob_can_extend(str(p), prefix) for p in _as_list(st.get("Resource")))


def _objects_covered(st: dict[str, Any], bucket_arn: str) -> bool:
    """Deny side: the statement covers every object of the bucket."""
    if "NotResource" in st:
        return False  # conservative: keep the allow
    prefix = bucket_arn + "/"
    return any(glob_covers_all(str(p), prefix) for p in _as_list(st.get("Resource")))


def _bucket_covered(st: dict[str, Any], bucket_arn: str) -> bool:
    if "NotResource" in st:
        return False
    return any(glob_match(str(p), bucket_arn) for p in _as_list(st.get("Resource")))


def _grant(
    docs: list[tuple[str, dict | None]], bucket_arn: str, action: str, object_level: bool
) -> tuple[bool, bool, set[str]]:
    """(granted, conditional_only, policy keys) for one action on one bucket."""
    allow_keys_plain: set[str] = set()
    allow_keys_cond: set[str] = set()
    denied = False
    for key, doc in docs:
        for st in statements(doc):
            if not _action_applies(st, action):
                continue
            effect = st.get("Effect")
            if effect == "Deny":
                if st.get("Condition"):
                    continue
                covered = (
                    _objects_covered(st, bucket_arn)
                    if object_level
                    else _bucket_covered(st, bucket_arn)
                )
                denied = denied or covered
            elif effect == "Allow":
                hit = (
                    _objects_match(st, bucket_arn)
                    if object_level
                    else _bucket_arn_matches(st, bucket_arn)
                )
                if hit:
                    (allow_keys_cond if st.get("Condition") else allow_keys_plain).add(key)
    if denied or not (allow_keys_plain or allow_keys_cond):
        return False, False, set()
    return True, not allow_keys_plain, allow_keys_plain | allow_keys_cond


def _access(docs: list[tuple[str, dict | None]], bucket_arn: str) -> Reach | None:
    read_parts = [
        _grant(docs, bucket_arn, READ_OBJECT, True),
        _grant(docs, bucket_arn, LIST_BUCKET, False),
    ]
    write_parts = [_grant(docs, bucket_arn, a, True) for a in WRITE_OBJECT]

    def combine(parts: list[tuple[bool, bool, set[str]]]) -> tuple[bool, bool, set[str]]:
        granted = [p for p in parts if p[0]]
        if not granted:
            return False, False, set()
        keys = set().union(*(p[2] for p in granted))
        return True, all(p[1] for p in granted), keys

    can_read, read_cond, read_keys = combine(read_parts)
    can_write, write_cond, write_keys = combine(write_parts)
    if not (can_read or can_write):
        return None
    return Reach(
        principal_arn="",
        bucket_arn=bucket_arn,
        can_read=can_read,
        can_write=can_write,
        conditional=(can_read and read_cond) or (can_write and write_cond),
        policy_keys=sorted(read_keys | write_keys),
    )


def _identity_docs(inventory: dict[str, Any]) -> list[tuple[str, list[tuple[str, dict | None]]]]:
    policies = inventory.get("policies") or {}
    groups = {g["name"]: g for g in inventory.get("groups") or []}

    def docs(keys: list[str]) -> list[tuple[str, dict | None]]:
        return [(k, (policies.get(k) or {}).get("document")) for k in keys]

    out = []
    for user in inventory.get("users") or []:
        keys = list(user.get("attached_policy_arns") or []) + list(
            user.get("inline_policy_keys") or []
        )
        for gname in user.get("groups") or []:
            g = groups.get(gname) or {}
            keys += list(g.get("attached_policy_arns") or []) + list(
                g.get("inline_policy_keys") or []
            )
        out.append((user["arn"], docs(list(dict.fromkeys(keys)))))
    for role in inventory.get("roles") or []:
        keys = list(role.get("attached_policy_arns") or []) + list(
            role.get("inline_policy_keys") or []
        )
        out.append((role["arn"], docs(keys)))
    return out


def bucket_reach(inventory: dict[str, Any]) -> list[Reach]:
    """Reach rows for every (identity, bucket) pair with read or write access, sorted by
    principal then bucket."""
    buckets = [b["arn"] for b in inventory.get("buckets") or []]
    rows: list[Reach] = []
    for principal, docs in _identity_docs(inventory):
        if not any(d for _, d in docs):
            continue
        for bucket_arn in buckets:
            r = _access(docs, bucket_arn)
            if r is not None:
                rows.append(
                    Reach(
                        principal_arn=principal,
                        bucket_arn=bucket_arn,
                        can_read=r.can_read,
                        can_write=r.can_write,
                        conditional=r.conditional,
                        policy_keys=r.policy_keys,
                    )
                )
    return sorted(rows, key=lambda r: (r.principal_arn, r.bucket_arn))
