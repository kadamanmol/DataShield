"""Effective access to S3 buckets, from an inventory of schema_version 2.

Implements "Effective access engine (E1)" in docs/product/features/wave-2-contract.md.
Pure: standard library only, no database, no network. v1 inventories keep using
app.cloud.aws.reach.

For every principal and bucket it asks two questions, read (s3:GetObject on the bucket's
objects) and write (s3:PutObject), and returns one ReachRow per pair that can do either.

Principals: the account's IAM users (own policies plus their groups') and roles (own
policies), and the principals that bucket policies name: "*" (anyone), other accounts (as
arn:aws:iam::<id>:root) and AWS services, each evaluated on the buckets whose policy
names it in an Allow. "*" in a bucket policy also names the account's own users and roles,
so they get a row for a public bucket (via "bucket_policy").

One request (principal, action, resource) is decided like this:

1. Explicit Deny: a Deny that covers the request in the principal's identity policies, its
   permissions boundary, the resource's policy (bucket, key or trust policy) or an SCP on
   the account path denies. A Deny with a Condition "may deny": the answer becomes
   conditional.
2. Allow: (identity policy allows, and the boundary, when present, also allows) or the
   bucket policy names the principal (same account: either side is enough; another account,
   anyone and services: the bucket policy only; a bucket policy naming the own account's
   root delegates to IAM and grants nothing by itself). For the account's own users and
   roles that are not service-linked, every level of the account path (root, OUs, account)
   must have an SCP that allows the action. SCPs do not apply to the management account.
3. SSE-KMS bucket with a customer key: read also needs kms:Decrypt from the key policy (the
   principal named, or "*"), or, when the key policy names the principal's own account
   root, from the identity policy. Not granted: read is dropped. Key policy unknown:
   limits.kms "unknown" and the row is conditional. A key that is not Enabled decrypts
   nothing.
4. Role chains: a user or role whose identity policy allows sts:AssumeRole on a role whose
   trust policy names it (or its account root) also reaches what that role reaches. At most
   3 hops, no cycles. `via` lists the terminal grant's sources, then each hop in order.
5. Conditions are never evaluated: any Condition on a deciding statement makes the row
   conditional.

Choices where the contract is silent (also in the build notes):
- Read is s3:GetObject only and write s3:PutObject only (not ListBucket/DeleteObject).
- An Allow counts when it reaches at least one object of the bucket; an unconditional Deny
  only when it covers every object.
- A boundary named on a principal but not present in `policies`, a missing
  permissions_boundary_arn key, or a bucket policy that could not be read (key absent)
  make the row conditional and the limit "unknown" (bucket_policy_deny "unknown").
- Public access block settings are not applied here (the rules apply them).
- policy_keys lists identity policies (and the hops' sts:AssumeRole policies) that grant;
  a bucket policy grant shows as "bucket_policy" in `via` only.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from app.cloud.access.policy import (
    DocResult,
    Level,
    Principal,
    Target,
    as_list,
    document,
    evaluate_document,
    principal_account,
    statements,
)

READ_ACTION = "s3:GetObject"
WRITE_ACTION = "s3:PutObject"
ASSUME_ACTION = "sts:AssumeRole"
DECRYPT_ACTION = "kms:Decrypt"
MAX_CHAIN = 3
_SERVICE_LINKED_PATH = ":role/aws-service-role/"
_PARTITION = re.compile(r"^arn:(aws[a-z-]*):")
_KMS_ALGORITHMS = ("aws:kms", "aws:kms:dsse")


@dataclass(frozen=True)
class ReachRow:
    principal_arn: str
    principal_kind: str  # user | role | anyone | external_account | aws_service | external_unknown
    bucket_arn: str
    can_read: bool
    can_write: bool
    decision: str  # allowed | conditional
    via: tuple[str, ...]
    policy_keys: tuple[str, ...]
    limits: Mapping[str, str] = field(hash=False, compare=True)
    confidence: str  # effective | inferred

    def to_dict(self) -> dict[str, Any]:
        return {
            "principal_arn": self.principal_arn,
            "principal_kind": self.principal_kind,
            "bucket_arn": self.bucket_arn,
            "can_read": self.can_read,
            "can_write": self.can_write,
            "decision": self.decision,
            "via": list(self.via),
            "policy_keys": list(self.policy_keys),
            "limits": {
                "boundary": self.limits["boundary"],
                "scp": self.limits["scp"],
                "kms": self.limits["kms"],
                "bucket_policy_deny": self.limits["bucket_policy_deny"],
            },
            "confidence": self.confidence,
        }


# ---------------------------------------------------------------- inventory model


@dataclass
class _Identity:
    principal: Principal
    docs: list[tuple[str, Any]]  # (policy key, document)
    boundary: str  # none | checked | unknown
    boundary_doc: Any = None
    service_linked: bool = False
    trust_policy: Any = None
    trust_known: bool = True


@dataclass
class _Bucket:
    arn: str
    policy: Any
    policy_known: bool
    kms: str  # not_needed | checked | unknown
    key: Mapping[str, Any] | None = None


@dataclass
class _Context:
    account: str | None
    identities: dict[str, _Identity]
    roles: list[_Identity]
    scp_levels: list[list[tuple[str, Any]]] | None  # None: SCPs do not apply / not read
    scp_limit: str  # checked | not_available
    access_cache: dict[tuple[str, str, str], Any] = field(default_factory=dict)
    assume_cache: dict[tuple[str, str], Any] = field(default_factory=dict)


def _partition(inv: Mapping[str, Any]) -> str:
    for kind in ("users", "roles", "groups"):
        for x in inv.get(kind) or []:
            m = _PARTITION.match(str(x.get("arn") or "")) if isinstance(x, Mapping) else None
            if m:
                return m.group(1)
    return "aws"


def _boundary(holder: Mapping[str, Any], policies: Mapping[str, Any]) -> tuple[str, Any]:
    if "permissions_boundary_arn" not in holder:
        return "unknown", None
    arn = holder.get("permissions_boundary_arn")
    if not arn:
        return "none", None
    doc = document((policies.get(arn) or {}).get("document"))
    return ("checked", doc) if doc is not None else ("unknown", None)


def _identities(inv: Mapping[str, Any], account: str | None) -> tuple[dict, list]:
    policies = inv.get("policies") or {}
    groups = {g.get("name"): g for g in inv.get("groups") or [] if isinstance(g, Mapping)}

    def docs(keys: Iterable[str]) -> list[tuple[str, Any]]:
        return [(k, (policies.get(k) or {}).get("document")) for k in dict.fromkeys(keys)]

    out: dict[str, _Identity] = {}
    roles: list[_Identity] = []
    for u in inv.get("users") or []:
        arn = u.get("arn") if isinstance(u, Mapping) else None
        if not arn:
            continue
        keys = list(u.get("attached_policy_arns") or []) + list(u.get("inline_policy_keys") or [])
        for name in u.get("groups") or []:
            g = groups.get(name) or {}
            keys += list(g.get("attached_policy_arns") or []) + list(
                g.get("inline_policy_keys") or []
            )
        state, bdoc = _boundary(u, policies)
        out[arn] = _Identity(Principal(arn, "user", account), docs(keys), state, bdoc)
    for r in inv.get("roles") or []:
        arn = r.get("arn") if isinstance(r, Mapping) else None
        if not arn:
            continue
        keys = list(r.get("attached_policy_arns") or []) + list(r.get("inline_policy_keys") or [])
        state, bdoc = _boundary(r, policies)
        linked = r.get("service_linked")
        ident = _Identity(
            Principal(arn, "role", account),
            docs(keys),
            state,
            bdoc,
            service_linked=linked is True or (linked is None and _SERVICE_LINKED_PATH in arn),
            trust_policy=document(r.get("trust_policy")),
            trust_known=document(r.get("trust_policy")) is not None,
        )
        out[arn] = ident
        roles.append(ident)
    return out, sorted(roles, key=lambda i: i.principal.arn)


def _scps(inv: Mapping[str, Any]) -> tuple[list[list[tuple[str, Any]]] | None, str]:
    org = inv.get("organization")
    if not isinstance(org, Mapping):
        return None, "not_available"
    scps = org.get("scps")
    path = org.get("account_path")
    if not isinstance(scps, list) or not isinstance(path, list):
        return None, "not_available"
    if org.get("is_management_account") is True:
        return None, "checked"  # SCPs never limit the management account
    levels: list[list[tuple[str, Any]]] = []
    for target in path:
        attached = [
            (f"scp/{s.get('id') or s.get('name')}", s.get("document"))
            for s in scps
            if isinstance(s, Mapping) and target in (s.get("attached_to") or [])
        ]
        if attached:  # a level with no SCP listed is treated as not limiting
            levels.append(attached)
    return levels, "checked"


def _key_index(inv: Mapping[str, Any]) -> dict[str, Mapping[str, Any]] | None:
    """KMS keys by ARN, id, alias name and alias ARN; None when keys were not read."""
    keys = inv.get("kms_keys")
    if not isinstance(keys, list):
        return None
    index: dict[str, Mapping[str, Any]] = {}
    for k in keys:
        if not isinstance(k, Mapping):
            continue
        arn = k.get("arn")
        refs = [arn, k.get("id"), *as_list(k.get("aliases"))]
        if isinstance(arn, str) and arn.startswith("arn:"):
            prefix = arn.rsplit(":", 1)[0]
            refs += [f"{prefix}:{a}" for a in as_list(k.get("aliases")) if isinstance(a, str)]
        for ref in refs:
            if isinstance(ref, str) and ref:
                index[ref] = k
    return index


def _bucket(b: Mapping[str, Any], keys: dict[str, Mapping[str, Any]] | None) -> _Bucket | None:
    arn = b.get("arn") or (f"arn:aws:s3:::{b['name']}" if b.get("name") else None)
    if not arn:
        return None
    policy_known = "policy" in b
    policy = document(b.get("policy")) if policy_known else None
    if policy_known and b.get("policy") is not None and policy is None:
        policy_known = False  # present but unreadable
    enc = b.get("encryption")
    if not isinstance(enc, Mapping) and not b.get("kms_key_arn"):
        return _Bucket(arn, policy, policy_known, "unknown")  # encryption not read
    enc = enc if isinstance(enc, Mapping) else {}
    key_ref = b.get("kms_key_arn") or enc.get("kms_key_id")
    if enc.get("algorithm") not in _KMS_ALGORITHMS and not b.get("kms_key_arn"):
        return _Bucket(arn, policy, policy_known, "not_needed")
    if not key_ref:
        return _Bucket(arn, policy, policy_known, "not_needed")  # the AWS managed aws/s3 key
    key = (keys or {}).get(key_ref)
    if key is None:
        return _Bucket(arn, policy, policy_known, "unknown")
    if key.get("manager") == "AWS":
        return _Bucket(arn, policy, policy_known, "not_needed")
    if key.get("manager") != "CUSTOMER" or document(key.get("policy")) is None:
        return _Bucket(arn, policy, policy_known, "unknown", key)
    return _Bucket(arn, policy, policy_known, "checked", key)


# ---------------------------------------------------------------- one request


@dataclass(frozen=True)
class _Answer:
    level: Level
    sources: tuple[str, ...] = ()
    keys: frozenset[str] = frozenset()


_NO = _Answer(Level.NONE)


def _scp_applies(ctx: _Context, ident: _Identity | None) -> bool:
    return (
        ctx.scp_levels is not None
        and ident is not None
        and ident.principal.kind in ("user", "role")
        and not ident.service_linked
    )


def _is_public_principal(block: Any) -> bool:
    if block == "*":
        return True
    if isinstance(block, dict):
        aws = block.get("AWS")
        values = aws if isinstance(aws, list) else [aws]
        return "*" in values
    return False


def _without_public_allows(doc: Any) -> Any:
    """The policy without its Allow statements for everyone (Principal "*" or NotPrincipal)."""
    if not isinstance(doc, dict):
        return doc
    kept = [
        st
        for st in statements(doc)
        if not (
            st.get("Effect") == "Allow"
            and ("NotPrincipal" in st or _is_public_principal(st.get("Principal")))
        )
    ]
    return {**doc, "Statement": kept}


def _decide(
    ctx: _Context,
    p: Principal,
    action: str,
    target: Target,
    resource_policy: Any,
    resource_known: bool,
    mode: str,
) -> _Answer:
    """One request by `p`.

    mode 's3': the bucket policy or (same account) the identity policy grants.
    mode 'kms': the key policy grants; when it names the own account root, the identity
    policy must grant too. mode 'trust': the identity policy and the trust policy (naming
    the principal or its account root) must both grant.
    """
    ident = ctx.identities.get(p.arn) if p.kind in ("user", "role") else None
    res = evaluate_document(resource_policy, action, target, p)
    if ident is not None and mode == "s3":
        # A public ("*") grant is reported once, as the anyone row; it does not give every
        # identity of the account a row of its own. Public Deny statements still apply.
        public_free = evaluate_document(_without_public_allows(resource_policy), action, target, p)
        res = DocResult(
            allow=public_free.allow, account_allow=public_free.account_allow, deny=res.deny
        )

    # 1. explicit deny: resource policy, identity policies, boundary, SCPs
    deny = res.deny
    id_results = []
    boundary = None
    if ident is not None:
        id_results = [(k, evaluate_document(d, action, target)) for k, d in ident.docs]
        deny = max([deny, *(r.deny for _, r in id_results)])
        if ident.boundary == "checked":
            boundary = evaluate_document(ident.boundary_doc, action, target)
            deny = max(deny, boundary.deny)
    scp_applies = _scp_applies(ctx, ident)
    scp_level = Level.ALLOW
    if scp_applies:
        for level_docs in ctx.scp_levels or []:
            results = [evaluate_document(d, action, target) for _, d in level_docs]
            deny = max([deny, *(r.deny for r in results)])
            scp_level = min(scp_level, max(r.allow for r in results))
    if deny == Level.ALLOW:
        return _NO

    # 2. allow
    raw_id = max([Level.NONE, *(r.allow for _, r in id_results)])
    id_level = raw_id
    if id_level and boundary is not None:
        id_level = min(id_level, boundary.allow)
    elif id_level and ident is not None and ident.boundary == "unknown":
        id_level = min(id_level, Level.COND)
    if ident is None:
        # Other accounts, anyone, services, federated/unknown: only the resource policy can
        # grant. A grant to the other account's root is "direct" (res.allow); a grant that
        # names only a specific member of that account is "account", which we surface
        # conservatively as a conditional row (we model the account as one principal and so
        # cannot say the whole account has access).
        grant = (
            Level.NONE if mode == "trust" else max(res.allow, min(res.account_allow, Level.COND))
        )
    elif mode == "s3":
        grant = max(res.allow, id_level)
    elif mode == "kms":
        grant = max(res.allow, min(res.account_allow, id_level))
    else:
        grant = min(id_level, max(res.allow, res.account_allow))
    if scp_applies:
        grant = min(grant, scp_level)
    if not grant:
        return _NO
    if deny == Level.COND or not resource_known:
        grant = min(grant, Level.COND)

    sources: list[str] = []
    keys: frozenset[str] = frozenset()
    top = max(res.allow, id_level) if mode == "s3" else id_level
    if id_level and id_level >= top:
        sources.append("identity_policy")
        keys = frozenset(k for k, r in id_results if r.allow and r.allow == raw_id)
    if mode == "s3" and res.allow and res.allow >= top:
        sources.append("bucket_policy")
    return _Answer(grant, tuple(sources), keys)


# ---------------------------------------------------------------- buckets and chains


@dataclass(frozen=True)
class _Path:
    hops: tuple[str, ...]  # role ARNs assumed, in order
    level: Level
    keys: frozenset[str]


def _chains(ctx: _Context, start: _Identity) -> list[_Path]:
    """The roles `start` can reach by sts:AssumeRole, up to MAX_CHAIN hops, no cycles.

    Breadth first: each role is kept once, on its shortest path (ties: the hops' ARNs in
    order). The start itself is the empty path, first.
    """
    first = _Path((), Level.ALLOW, frozenset())
    paths = [first]
    seen = {start.principal.arn}
    frontier = [(start, first)]
    for _ in range(MAX_CHAIN):
        nxt: list[tuple[_Identity, _Path]] = []
        for ident, path in frontier:
            for role in ctx.roles:
                if role.principal.arn in seen:
                    continue
                level, keys = _can_assume(ctx, ident, role)
                if not level:
                    continue
                step = _Path(
                    (*path.hops, role.principal.arn), min(path.level, level), path.keys | keys
                )
                nxt.append((role, step))
        nxt.sort(key=lambda x: x[1].hops)
        frontier = []
        for role, step in nxt:
            if role.principal.arn not in seen:
                seen.add(role.principal.arn)
                frontier.append((role, step))
                paths.append(step)
    return paths


def _can_assume(ctx: _Context, ident: _Identity, role: _Identity) -> tuple[Level, frozenset[str]]:
    key = (ident.principal.arn, role.principal.arn)
    if key not in ctx.assume_cache:
        ans = _decide(
            ctx,
            ident.principal,
            ASSUME_ACTION,
            Target(role.principal.arn),
            role.trust_policy,
            role.trust_known,
            "trust",
        )
        ctx.assume_cache[key] = (ans.level, ans.keys)
    return ctx.assume_cache[key]


def _decrypt(ctx: _Context, p: Principal, bucket: _Bucket) -> Level:
    if bucket.kms == "not_needed":
        return Level.ALLOW
    if bucket.kms == "unknown" or bucket.key is None:
        return Level.COND
    state = bucket.key.get("state")
    if isinstance(state, str) and state != "Enabled":
        return Level.NONE
    key_arn = str(bucket.key.get("arn") or "")
    ans = _decide(
        ctx, p, DECRYPT_ACTION, Target(key_arn), document(bucket.key.get("policy")), True, "kms"
    )
    level = ans.level
    if level and state is None:
        level = min(level, Level.COND)
    return level


@dataclass(frozen=True)
class _Access:
    level: Level
    via: tuple[str, ...]
    keys: frozenset[str]
    path: tuple[str, ...]


def _access(ctx: _Context, p: Principal, bucket: _Bucket, action: str) -> _Answer:
    key = (p.arn, bucket.arn, action)
    if key not in ctx.access_cache:
        ctx.access_cache[key] = _access_uncached(ctx, p, bucket, action)
    return ctx.access_cache[key]


def _access_uncached(ctx: _Context, p: Principal, bucket: _Bucket, action: str) -> _Answer:
    ans = _decide(
        ctx,
        p,
        action,
        Target.bucket_objects(bucket.arn),
        bucket.policy,
        bucket.policy_known,
        "s3",
    )
    if ans.level and action == READ_ACTION:
        kms = _decrypt(ctx, p, bucket)
        if not kms:
            return _NO
        ans = _Answer(min(ans.level, kms), ans.sources, ans.keys)
    return ans


def _best(candidates: list[_Access]) -> _Access | None:
    best: _Access | None = None
    for c in candidates:  # already in path order: the first of the best level wins
        if c.level and (best is None or c.level > best.level):
            best = c
    return best


def _boundary_limit(ctx: _Context, arns: Iterable[str]) -> str:
    states = {ctx.identities[a].boundary for a in arns if a in ctx.identities}
    if "unknown" in states:
        return "unknown"
    return "checked" if "checked" in states else "none"


def _row(
    ctx: _Context,
    p: Principal,
    bucket: _Bucket,
    read: _Access | None,
    write: _Access | None,
) -> ReachRow:
    chosen = [a for a in (read, write) if a is not None]
    via: list[str] = []
    keys: set[str] = set()
    arns = {p.arn}
    for a in chosen:
        for v in a.via:
            if v not in via:
                via.append(v)
        keys |= a.keys
        arns.update(a.path)
    if "bucket_policy" in via:
        keys.add(f"bucket/{bucket.arn.split(':::', 1)[-1]}/policy")
    conditional = any(a.level == Level.COND for a in chosen)
    limits = {
        "boundary": _boundary_limit(ctx, arns),
        "scp": ctx.scp_limit,
        "kms": bucket.kms,
        "bucket_policy_deny": "checked" if bucket.policy_known else "unknown",
    }
    decision = "conditional" if conditional else "allowed"
    confidence = (
        "effective" if decision == "allowed" and "unknown" not in limits.values() else "inferred"
    )
    return ReachRow(
        principal_arn=p.arn,
        principal_kind=p.kind,
        bucket_arn=bucket.arn,
        can_read=read is not None,
        can_write=write is not None,
        decision=decision,
        via=tuple(via),
        policy_keys=tuple(sorted(keys)),
        limits=limits,
        confidence=confidence,
    )


def _identity_rows(ctx: _Context, ident: _Identity, buckets: list[_Bucket]) -> list[ReachRow]:
    paths = _chains(ctx, ident)
    rows = []
    for bucket in buckets:
        per_action: dict[str, list[_Access]] = {READ_ACTION: [], WRITE_ACTION: []}
        for path in paths:
            terminal = ctx.identities[path.hops[-1]] if path.hops else ident
            for action, found in per_action.items():
                ans = _access(ctx, terminal.principal, bucket, action)
                level = min(ans.level, path.level)
                if level:
                    hops = tuple(f"assumed_role:{h}" for h in path.hops)
                    found.append(
                        _Access(level, ans.sources + hops, ans.keys | path.keys, path.hops)
                    )
        read, write = _best(per_action[READ_ACTION]), _best(per_action[WRITE_ACTION])
        if read or write:
            rows.append(_row(ctx, ident.principal, bucket, read, write))
    return rows


def _policy_principals(bucket: _Bucket, own: str | None, partition: str) -> list[Principal]:
    """Anyone, other accounts and services that one bucket's policy allows.

    Each is evaluated on that bucket only: another account is reported where a bucket
    policy names it, not on every public bucket ("*" shows as the anyone row there).
    """
    found: dict[str, Principal] = {}
    for st in statements(bucket.policy):
        if st.get("Effect") != "Allow":
            continue
        if "NotPrincipal" in st or st.get("Principal") == "*":
            found["*"] = Principal("*", "anyone")
            continue
        block = st.get("Principal")
        if not isinstance(block, Mapping):
            continue
        for value in as_list(block.get("AWS")):
            if not isinstance(value, str):
                continue
            if value == "*":
                found["*"] = Principal("*", "anyone")
                continue
            account = principal_account(value)
            if account and account != own:
                arn = f"arn:{partition}:iam::{account}:root"
                found[arn] = Principal(arn, "external_account", account)
        for value in as_list(block.get("Service")):
            if isinstance(value, str) and value:
                found[value] = Principal(value, "aws_service", service=value)
        # Federated (web-identity/SAML) and CanonicalUser grants are not AWS account
        # principals; surface them as an external_unknown principal rather than dropping.
        for field_name in ("Federated", "CanonicalUser"):
            for value in as_list(block.get(field_name)):
                if isinstance(value, str) and value:
                    found[value] = Principal(value, "external_unknown")
    return [found[k] for k in sorted(found)]


def effective_reach(inventory: Mapping[str, Any]) -> list[ReachRow]:
    """Reach rows for every (principal, bucket) pair that can read or write, sorted by
    principal ARN then bucket ARN."""
    own = inventory.get("account_id")
    own = own if isinstance(own, str) and principal_account(own) == own else None
    partition = _partition(inventory)
    identities, roles = _identities(inventory, own)
    scp_levels, scp_limit = _scps(inventory)
    ctx = _Context(own, identities, roles, scp_levels, scp_limit)
    keys = _key_index(inventory)
    buckets = [
        b
        for b in (
            _bucket(x, keys) for x in inventory.get("buckets") or [] if isinstance(x, Mapping)
        )
        if b is not None
    ]

    rows: list[ReachRow] = []
    for arn in sorted(identities):
        rows += _identity_rows(ctx, identities[arn], buckets)
    for bucket in buckets:
        for p in _policy_principals(bucket, own, partition):
            read = _access(ctx, p, bucket, READ_ACTION)
            write = _access(ctx, p, bucket, WRITE_ACTION)
            r = _Access(read.level, read.sources, read.keys, ()) if read.level else None
            w = _Access(write.level, write.sources, write.keys, ()) if write.level else None
            if r or w:
                rows.append(_row(ctx, p, bucket, r, w))
    return sorted(rows, key=lambda r: (r.principal_arn, r.bucket_arn))
