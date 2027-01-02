"""A small IAM policy evaluator: does one statement, or one document, match a request?

Pure standard library. Used by the effective access engine (engine.py). It answers for one
request (action, resource, principal) and never evaluates the contents of a Condition: a
matching statement with a Condition counts as "conditional" (Level.COND).

- Action / NotAction: IAM `*` and `?` wildcards, case-insensitive.
- Resource / NotResource: the same wildcards, case-sensitive. A statement with neither
  (trust policies) applies to every resource. For S3 object actions the target is "some
  object of the bucket": an Allow matches when its pattern reaches at least one object,
  a Deny only when it covers every object (so a Deny on one prefix never removes the
  bucket-wide grant).
- Principal / NotPrincipal (resource policies only): "*" and {"AWS": "*"} match every
  principal; an account id or `arn:aws:iam::<id>:root` matches every principal of that
  account (kind "account", which a caller treats as delegation for its own account); a
  user or role ARN matches that principal; `arn:aws:sts::<id>:assumed-role/<name>/<s>`
  matches the role; {"Service": "..."} matches that service principal. NotPrincipal
  matches every principal not matched by its list. {"Federated": ...} and
  {"CanonicalUser": ...} match only an "external_unknown" principal carrying that entry's
  value (the engine surfaces such a grant instead of dropping it).

A resource-policy statement's granted level is ALLOW, but COND (conditional) when it has a
Condition or is a NotPrincipal statement, whose exclusion semantics are subtle enough that
any access it grants is reported conservatively for review rather than as a clean allow.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import IntEnum
from functools import lru_cache
from typing import Any

_ACCOUNT_ID = re.compile(r"^\d{12}$")
_ARN_ACCOUNT = re.compile(r"^arn:aws[a-z-]*:(?:iam|sts)::(\d{12}):(.*)$")


class Level(IntEnum):
    """How strongly something is granted (or denied): none, only under a Condition, always."""

    NONE = 0
    COND = 1
    ALLOW = 2


# ---------------------------------------------------------------- documents


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, list | tuple) else [value]


def document(value: Any) -> dict[str, Any] | None:
    """The policy as a dict, or None when missing or unreadable (a JSON string is parsed)."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return None
    return value if isinstance(value, dict) else None


def statements(doc: Any) -> list[dict[str, Any]]:
    d = document(doc)
    if d is None:
        return []
    return [s for s in as_list(d.get("Statement")) if isinstance(s, dict)]


# ---------------------------------------------------------------- wildcards


@lru_cache(maxsize=8192)
def _glob(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    body = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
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
            elif p in ("?", ch):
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


# ---------------------------------------------------------------- request parts


@dataclass(frozen=True)
class Target:
    """The resource of a request: one ARN, or (objects=True) the objects of a bucket."""

    arn: str
    objects: bool = False

    @staticmethod
    def bucket_objects(bucket_arn: str) -> Target:
        return Target(bucket_arn, objects=True)


@dataclass(frozen=True)
class Principal:
    """Who makes the request.

    kind: "user" | "role" | "anyone" | "external_account" | "aws_service" |
    "external_unknown" (a Federated or CanonicalUser principal named by a resource policy).
    account: the 12-digit account (None for anyone, services and external_unknown). service:
    the service principal name for aws_service.
    """

    arn: str
    kind: str
    account: str | None = None
    service: str | None = None


def action_matches(st: dict[str, Any], action: str) -> bool:
    if "NotAction" in st:
        return not any(
            glob_match(str(p), action, ignore_case=True) for p in as_list(st["NotAction"])
        )
    return any(glob_match(str(p), action, ignore_case=True) for p in as_list(st.get("Action")))


def _one_reaches(pattern: str, target: Target) -> bool:
    if target.objects:
        return glob_can_extend(pattern, target.arn + "/")
    return glob_match(pattern, target.arn)


def _one_covers(pattern: str, target: Target) -> bool:
    if target.objects:
        return glob_covers_all(pattern, target.arn + "/")
    return glob_match(pattern, target.arn)


def resource_reaches(st: dict[str, Any], target: Target) -> bool:
    """Allow side: the statement applies to at least part of the target."""
    if "NotResource" in st:
        return not any(_one_covers(str(p), target) for p in as_list(st["NotResource"]))
    if "Resource" not in st:
        return True
    return any(_one_reaches(str(p), target) for p in as_list(st["Resource"]))


def resource_covers(st: dict[str, Any], target: Target) -> bool:
    """Deny side: the statement applies to the whole target."""
    if "NotResource" in st:
        return not any(_one_reaches(str(p), target) for p in as_list(st["NotResource"]))
    if "Resource" not in st:
        return True
    return any(_one_covers(str(p), target) for p in as_list(st["Resource"]))


def principal_account(value: str) -> str | None:
    """The account of an account id or an IAM/STS ARN, else None."""
    if _ACCOUNT_ID.match(value):
        return value
    m = _ARN_ACCOUNT.match(value)
    return m.group(1) if m else None


def _entry_match(kind: str, value: Any, p: Principal) -> str | None:
    """'direct', 'account' or None for one entry of a Principal block."""
    if not isinstance(value, str):
        return None
    if kind == "Service":
        return "direct" if p.kind == "aws_service" and value == p.service else None
    if kind in ("Federated", "CanonicalUser"):
        # A web-identity/SAML provider or a canonical-user id is not an AWS account
        # principal; it is surfaced by the engine as an external_unknown principal keyed
        # on the entry's own value, which this matches directly.
        return "direct" if p.kind == "external_unknown" and value == p.arn else None
    if kind != "AWS":
        return None
    if value == "*":
        return "direct"
    account = principal_account(value)
    if account is None or p.account is None or account != p.account:
        return None
    rest = value.split(":", 5)[5] if value.startswith("arn:") else "root"
    if p.kind == "external_account":
        # The account id or ':root' trusts the whole other account directly. A specific
        # user/role ARN trusts only that member; we model the other account as a single
        # principal, so report it at account granularity and let the engine surface it
        # conservatively (a conditional external row) rather than claiming the whole
        # account has access.
        return "direct" if rest == "root" else "account"
    if rest == "root":
        return "account"
    if value == p.arn:
        return "direct"
    if rest.startswith("assumed-role/") and p.kind == "role":
        name = rest.split("/")[1] if rest.count("/") >= 1 else ""
        return "direct" if p.arn.rsplit("/", 1)[-1] == name else None
    return None


def _block_match(block: Any, p: Principal) -> str | None:
    if block == "*":
        return "direct"
    if not isinstance(block, dict):
        return None
    best = None
    for kind, values in block.items():
        for value in as_list(values):
            m = _entry_match(str(kind), value, p)
            if m == "direct":
                return "direct"
            best = best or m
    return best


def principal_match(st: dict[str, Any], p: Principal | None) -> str | None:
    """How a resource-policy statement names `p`: 'direct', 'account' or None.

    With p None (identity policies, boundaries, SCPs) every statement applies: 'direct'.
    """
    if p is None:
        return "direct"
    if "NotPrincipal" in st:
        return None if _block_match(st["NotPrincipal"], p) else "direct"
    if "Principal" not in st:
        return None
    return _block_match(st["Principal"], p)


# ---------------------------------------------------------------- documents


@dataclass(frozen=True)
class DocResult:
    """One document's answer for one request.

    allow: Allow statements that name the principal directly (or any Allow, for documents
    without principals). account_allow: Allow statements that name only the principal's
    account. deny: Deny statements that cover the request (COND when only conditional).
    """

    allow: Level = Level.NONE
    account_allow: Level = Level.NONE
    deny: Level = Level.NONE


def _level(st: dict[str, Any]) -> Level:
    # A NotPrincipal Allow grants to "everyone except …"; its exclusion semantics are subtle,
    # so any access it grants is surfaced conservatively as conditional, like a Condition.
    if st.get("Condition") or "NotPrincipal" in st:
        return Level.COND
    return Level.ALLOW


def evaluate_document(
    doc: Any, action: str, target: Target, principal: Principal | None = None
) -> DocResult:
    """Match every statement of `doc` against (action, target, principal)."""
    allow = account_allow = deny = Level.NONE
    for st in statements(doc):
        if not action_matches(st, action):
            continue
        who = principal_match(st, principal)
        if who is None:
            continue
        effect = st.get("Effect")
        if effect == "Deny":
            # A conditional Deny "may deny" wherever it reaches; an unconditional one only
            # denies what it covers completely.
            if st.get("Condition"):
                if resource_reaches(st, target):
                    deny = max(deny, Level.COND)
            elif resource_covers(st, target):
                deny = Level.ALLOW
        elif effect == "Allow" and resource_reaches(st, target):
            if who == "direct":
                allow = max(allow, _level(st))
            else:
                account_allow = max(account_allow, _level(st))
    return DocResult(allow, account_allow, deny)
