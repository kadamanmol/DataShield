"""Pure pieces of the cloud backend: inventory -> exposure-model rows, keys, summaries and
sanitised errors. No database and no FastAPI here, so all of it is unit-tested without
PostgreSQL (tests/unit/test_cloud_mapping.py); app.cloud.ingest does the upserts.

How one AWS inventory (schema_version 1) lands in the shared exposure model:

  bucket          asset, asset_type 's3_bucket', external_key = bucket ARN,
                  display_path = bucket name, attributes = the scanner's bucket facts
  IAM user / role accessor, accessor_type 'aws_iam_user' / 'aws_iam_role', external_key = ARN,
                  name = IAM name, product 'aws', can_send_out NULL, attributes = identity facts
  reach row       access edge identity -> bucket, evidence_kind 'iam_identity_policy',
                  confidence 'inferred', evidence = policy keys + conditional
  rule finding    finding on the subject's asset (bucket) or accessor (user, role); account
                  findings (root) have neither. details = the rule's evidence + title, fix,
                  subject and cloud_account_id (which is how an account's findings are found).

Access keys are kept as their last 4 characters only; no policy document, trust-policy
condition value (an external ID is a shared secret), session token or full key id is stored.
"""

import copy
import hashlib
import re
import secrets
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.rules.cloud_aws import CloudFinding, Unknown, policy_grants_full_admin

SOURCE_KIND = "cloud_account"
PROVIDER = "aws"
BUCKET_ASSET = "s3_bucket"
USER_ACCESSOR = "aws_iam_user"
ROLE_ACCESSOR = "aws_iam_role"
EDGE_KIND = "iam_identity_policy"
# Attached-policy analysis only (no SCPs, permission boundaries or resource policies).
EDGE_CONFIDENCE = "inferred"
RULE_PREFIX = "AWS-"
SEVERITIES = ("high", "medium", "low")
MAX_KEY = 255  # assets.external_key / accessors.external_key

ACCOUNT_ID = re.compile(r"^\d{12}$")
ROLE_NAME = re.compile(r"^[\w+=,.@-]{1,64}$", re.ASCII)
ROLE_PATH = re.compile(r"^(/[\w+=,.@-]+)*/$", re.ASCII)
EXTERNAL_ID = re.compile(r"^ds-[0-9a-f]{32}$")
REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d{1,2}$")
_SAFE_TOKEN = re.compile(r"[^A-Za-z0-9_.:-]")
_SAFE_RESOURCE = re.compile(r"[^\w+=,.@/:-]")
# A full AWS access key id: the AKIA (long-term) or ASIA (temporary) prefix and 16 more
# upper-case/digit characters. User/role ids (AROA…, AIDA…) are not access keys.
_FULL_KEY_ID = re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}")
MAX_ERRORS = 50


# ---------------------------------------------------------------- inputs


def new_external_id() -> str:
    """DataShield-generated external ID for one integration: "ds-" + 32 hex characters."""
    return "ds-" + secrets.token_hex(16)


def validate_role_arn(role_arn: str, account_id: str) -> str:
    """arn:aws:iam::<account_id>:role/<optional path/><name>, in the integration's own account.
    Returns the ARN stripped of surrounding spaces; raises ValueError with a safe message."""
    arn = (role_arn or "").strip()
    prefix = f"arn:aws:iam::{account_id}:role/"
    if not ACCOUNT_ID.match(account_id or ""):
        raise ValueError("account_id must be 12 digits")
    if not arn.startswith("arn:aws:iam::"):
        raise ValueError("role_arn must look like arn:aws:iam::<account id>:role/<name>")
    if not arn.startswith(prefix):
        raise ValueError("role_arn must be a role in the connected account")
    rest = arn[len(prefix) :]
    path, _, name = rest.rpartition("/")
    if not ROLE_NAME.match(name) or ("/" in rest and not ROLE_PATH.match(f"/{path}/")):
        raise ValueError("role_arn has an invalid role name")
    if len(arn) > 2048:
        raise ValueError("role_arn is too long")
    return arn


def validate_regions(regions: Iterable[str]) -> list[str]:
    out = sorted({r.strip() for r in regions})
    if len(out) > 40 or any(not REGION.match(r) for r in out):
        raise ValueError("regions must be AWS region names such as ap-south-1")
    return out


# ---------------------------------------------------------------- keys


def external_key(arn: str) -> str:
    """The ARN itself, or a hash of it when it would not fit the column (long IAM paths)."""
    if len(arn) <= MAX_KEY:
        return arn
    return "sha256:" + hashlib.sha256(arn.encode()).hexdigest()


def finding_dedup_key(organization_id: uuid.UUID, dedup_subject: str) -> str:
    """Hash of organization + the rule engine's dedup subject (rule id, subject ARN, and the
    key's last 4 or the root problem)."""
    raw = f"cloud:{organization_id}\x00{dedup_subject}"
    return hashlib.sha256(raw.encode()).hexdigest()


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _iso(dt: datetime | None) -> str | None:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def scanned_at(inventory: Mapping[str, Any]) -> datetime:
    """The inventory's scanned_at (the rules measure key ages against it), or now."""
    return parse_time(inventory.get("scanned_at")) or datetime.now(UTC)


# ---------------------------------------------------------------- assets (buckets)

BUCKET_FACTS = (
    "region",
    "created_at",
    "public_access_block",
    "policy_is_public",
    "acl_public",
    "encryption",
    "versioning",
    "logging_enabled",
    "tags",
    "errors",
)


def bucket_attributes(bucket: Mapping[str, Any]) -> dict[str, Any]:
    attrs = {"arn": bucket.get("arn"), **{k: bucket.get(k) for k in BUCKET_FACTS}}
    attrs["errors"] = sanitise_errors(bucket.get("errors") or [])
    return attrs


def bucket_rows(inventory: Mapping[str, Any], base: Mapping[str, Any]) -> list[dict[str, Any]]:
    """One asset row per bucket (by ARN), sorted by key. `base` holds organization_id,
    source_kind and source_id."""
    rows: dict[str, dict[str, Any]] = {}
    for b in inventory.get("buckets") or []:
        arn, name = b.get("arn"), b.get("name")
        if not isinstance(arn, str) or not arn:
            continue
        key = external_key(arn)
        rows[key] = {
            **base,
            "asset_type": BUCKET_ASSET,
            "external_key": key,
            "display_path": name if isinstance(name, str) else arn,
            "parent_asset_id": None,
            "attributes": bucket_attributes(b),
        }
    return [rows[k] for k in sorted(rows)]


# ---------------------------------------------------------------- accessors (IAM identities)


def _names(keys: Any, policies: Mapping[str, Any]) -> list[str] | None:
    if keys is None:
        return None
    out = []
    for key in keys:
        policy = policies.get(key) or {}
        name = policy.get("name") if isinstance(policy, Mapping) else None
        out.append(name if isinstance(name, str) and name else str(key).rsplit("/", 1)[-1])
    return sorted(out)


def _holder_admin(holder: Mapping[str, Any], policies: Mapping[str, Any]) -> bool | None:
    """True if any attached or inline policy allows "*" on "*"; None if a list or a policy
    could not be read and nothing else decides it."""
    unknown = False
    for field_name in ("attached_policy_arns", "inline_policy_keys"):
        keys = holder.get(field_name)
        if keys is None:
            unknown = True
            continue
        for key in keys:
            policy = policies.get(key)
            document = policy.get("document") if isinstance(policy, Mapping) else None
            if document is None:
                unknown = True
            elif policy_grants_full_admin(document):
                return True
    return None if unknown else False


def is_admin(
    identity: Mapping[str, Any],
    policies: Mapping[str, Any],
    groups: Mapping[str, Mapping[str, Any]] | None = None,
) -> bool | None:
    results = [_holder_admin(identity, policies)]
    if groups is not None:
        member_of = identity.get("groups")
        if member_of is None:
            results.append(None)
        for name in member_of or []:
            group = groups.get(name)
            results.append(None if group is None else _holder_admin(group, policies))
    if any(r is True for r in results):
        return True
    return None if any(r is None for r in results) else False


def access_keys(keys: Any) -> list[dict[str, Any]] | None:
    """Keys with the last 4 characters of their id only, whatever the scanner sent."""
    if keys is None:
        return None
    out = []
    for k in keys:
        if not isinstance(k, Mapping):
            continue
        last4 = k.get("key_id_last4")
        out.append(
            {
                "key_id_last4": str(last4)[-4:] if last4 else None,
                "status": k.get("status"),
                "created_at": k.get("created_at"),
                "last_used_at": k.get("last_used_at"),
            }
        )
    return out


def _latest(*values: Any) -> str | None:
    times = [t for t in (parse_time(v) for v in values) if t is not None]
    return _iso(max(times)) if times else None


def trust_summary(trust_policy: Any) -> dict[str, Any] | None:
    """Who may assume the role: principal types and values of Allow statements, and whether
    any of them requires an sts:ExternalId. Condition VALUES are never kept."""
    if not isinstance(trust_policy, Mapping):
        return None
    statements = trust_policy.get("Statement") or []
    if isinstance(statements, Mapping):
        statements = [statements]
    principals: set[tuple[str, str]] = set()
    external_id = False
    for st in statements:
        if not isinstance(st, Mapping) or st.get("Effect") != "Allow":
            continue
        principal = st.get("Principal")
        if principal == "*":
            principals.add(("AWS", "*"))
        elif isinstance(principal, Mapping):
            for kind, values in principal.items():
                for v in values if isinstance(values, list) else [values]:
                    principals.add((str(kind), str(v)))
        condition = st.get("Condition")
        if isinstance(condition, Mapping):
            for block in condition.values():
                if isinstance(block, Mapping) and any(
                    str(k).lower() == "sts:externalid" for k in block
                ):
                    external_id = True
    return {
        "principals": [{"type": t, "value": v} for t, v in sorted(principals)],
        "external_id_required": external_id,
    }


def user_attributes(
    user: Mapping[str, Any],
    policies: Mapping[str, Any],
    groups: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    keys = access_keys(user.get("access_keys"))
    return {
        "arn": user.get("arn"),
        "created_at": user.get("created_at"),
        "mfa_active": user.get("mfa_active"),
        "password_enabled": user.get("password_enabled"),
        "password_last_used_at": user.get("password_last_used_at"),
        "access_keys": keys,
        "last_used_at": _latest(
            user.get("password_last_used_at"), *[k.get("last_used_at") for k in keys or []]
        ),
        "groups": sorted(user["groups"]) if user.get("groups") is not None else None,
        "attached_policy_names": _names(user.get("attached_policy_arns"), policies),
        "inline_policy_names": _names(user.get("inline_policy_keys"), policies),
        "is_admin": is_admin(user, policies, groups),
    }


def role_attributes(role: Mapping[str, Any], policies: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "arn": role.get("arn"),
        "created_at": role.get("created_at"),
        "mfa_active": None,
        "password_enabled": None,  # nosec B105 - a flag, not a password
        "password_last_used_at": None,  # nosec B105 - a date, not a password
        "access_keys": [],
        "last_used_at": role.get("last_used_at"),
        "service_linked": role.get("service_linked"),
        "trust": trust_summary(role.get("trust_policy")),
        "attached_policy_names": _names(role.get("attached_policy_arns"), policies),
        "inline_policy_names": _names(role.get("inline_policy_keys"), policies),
        "is_admin": is_admin(role, policies),
    }


def identity_rows(inventory: Mapping[str, Any], base: Mapping[str, Any]) -> list[dict[str, Any]]:
    """One accessor row per IAM user and role (by ARN), sorted by key."""
    policies = inventory.get("policies") or {}
    groups = {
        g["name"]: g
        for g in inventory.get("groups") or []
        if isinstance(g, Mapping) and isinstance(g.get("name"), str)
    }
    rows: dict[str, dict[str, Any]] = {}
    for kind, accessor_type in (("users", USER_ACCESSOR), ("roles", ROLE_ACCESSOR)):
        for ident in inventory.get(kind) or []:
            arn, name = ident.get("arn"), ident.get("name")
            if not isinstance(arn, str) or not arn:
                continue
            attrs = (
                user_attributes(ident, policies, groups)
                if kind == "users"
                else role_attributes(ident, policies)
            )
            key = external_key(arn)
            rows[key] = {
                **base,
                "accessor_type": accessor_type,
                "name": (name if isinstance(name, str) and name else arn)[:200],
                "product": PROVIDER,
                "version": None,
                "external_key": key,
                "can_send_out": None,
                "attributes": attrs,
            }
    return [rows[k] for k in sorted(rows)]


# ---------------------------------------------------------------- access edges (reach)


@dataclass(frozen=True)
class EdgeFact:
    accessor_key: str
    asset_key: str
    can_read: bool
    can_write: bool
    evidence: dict[str, Any]
    confidence: str = EDGE_CONFIDENCE
    evidence_kind: str = EDGE_KIND


def edge_facts(inventory: Mapping[str, Any]) -> list[EdgeFact]:
    """One edge per (identity, bucket) from the scanner's reach list; rows whose identity or
    bucket is not in the inventory are skipped. Sorted by keys."""
    accessors = {
        external_key(i["arn"])
        for kind in ("users", "roles")
        for i in inventory.get(kind) or []
        if isinstance(i.get("arn"), str)
    }
    buckets = {
        external_key(b["arn"])
        for b in inventory.get("buckets") or []
        if isinstance(b.get("arn"), str)
    }
    facts: dict[tuple[str, str], dict[str, Any]] = {}
    for r in inventory.get("reach") or []:
        p, b = r.get("principal_arn"), r.get("bucket_arn")
        if not isinstance(p, str) or not isinstance(b, str):
            continue
        akey, bkey = external_key(p), external_key(b)
        if akey not in accessors or bkey not in buckets:
            continue
        fact = facts.setdefault(
            (akey, bkey),
            {"read": False, "write": False, "conditional": True, "keys": set()},
        )
        fact["read"] |= bool(r.get("can_read"))
        fact["write"] |= bool(r.get("can_write"))
        # Merged rows are conditional only if every one of them is.
        fact["conditional"] &= bool(r.get("conditional"))
        fact["keys"].update(str(k) for k in r.get("policy_keys") or [])
    return [
        EdgeFact(
            accessor_key=a,
            asset_key=b,
            can_read=f["read"],
            can_write=f["write"],
            evidence={"policy_keys": sorted(f["keys"]), "conditional": f["conditional"]},
        )
        for (a, b), f in sorted(facts.items())
    ]


# ---------------------------------------------------------------- findings


@dataclass(frozen=True)
class FindingFact:
    dedup_key: str
    rule_id: str
    rule_version: str
    severity: str
    subject_kind: str
    subject_key: str  # external key of the bucket or identity (unused for the account)
    details: dict[str, Any]


def finding_facts(
    findings: Iterable[CloudFinding], organization_id: uuid.UUID, cloud_account_id: uuid.UUID
) -> list[FindingFact]:
    out: dict[str, FindingFact] = {}
    for f in findings:
        key = finding_dedup_key(organization_id, f.dedup_subject)
        out[key] = FindingFact(
            dedup_key=key,
            rule_id=f.rule_id,
            rule_version=f.rule_version,
            severity=f.severity,
            subject_kind=f.subject_kind,
            subject_key=external_key(f.subject_arn),
            details={
                **f.details,
                "title": f.title,
                "fix": f.fix,
                "subject_arn": f.subject_arn,
                "subject_kind": f.subject_kind,
                "key_last4": f.key_last4,
                "cloud_account_id": str(cloud_account_id),
            },
        )
    return [out[k] for k in sorted(out)]


def seen_subjects(inventory: Mapping[str, Any]) -> set[str]:
    """ARNs this inventory read: buckets, users, roles, and the account root."""
    seen = {
        x["arn"]
        for kind in ("buckets", "users", "roles")
        for x in inventory.get(kind) or []
        if isinstance(x, Mapping) and isinstance(x.get("arn"), str)
    }
    account = inventory.get("account_id")
    if isinstance(account, str) and ACCOUNT_ID.match(account):
        partition = "aws"
        for arn in seen:
            if arn.startswith("arn:") and ":iam::" in arn:
                partition = arn.split(":", 2)[1]
                break
        seen.add(f"arn:{partition}:iam::{account}:root")
    return seen


@dataclass(frozen=True)
class OpenFinding:
    id: uuid.UUID
    dedup_key: str
    rule_id: str
    subject_arn: str | None
    key_last4: str | None


def findings_to_resolve(
    open_findings: Iterable[OpenFinding],
    produced_keys: set[str],
    *,
    partial: bool,
    seen: set[str],
    unknowns: Iterable[Unknown],
) -> list[uuid.UUID]:
    """Open findings of the account that this scan no longer produced.

    A complete scan resolves every one. A partial scan resolves one only when the scan read its
    subject and no rule check on that subject (and key) was left unknown: a value the scanner
    could not read must never make a finding look fixed.
    """
    blocked: set[tuple[str, str | None, str | None]] = {
        (u.rule_id, u.subject_arn, u.key_last4) for u in unknowns
    }
    out = []
    for f in open_findings:
        if f.dedup_key in produced_keys:
            continue
        if partial:
            if f.subject_arn is None or f.subject_arn not in seen:
                continue
            if (f.rule_id, f.subject_arn, None) in blocked:
                continue
            if f.key_last4 and (f.rule_id, f.subject_arn, f.key_last4) in blocked:
                continue
        out.append(f.id)
    return sorted(out)


# ---------------------------------------------------------------- summary and errors


def severity_counts(severities: Iterable[str]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    for s in severities:
        s = "high" if s == "critical" else s
        if s in counts:
            counts[s] += 1
    return counts


def summary(inventory: Mapping[str, Any], findings: Iterable[CloudFinding]) -> dict[str, Any]:
    """scan_jobs.summary: {buckets, users, roles, findings: {high, medium, low}}."""
    return {
        "buckets": len(inventory.get("buckets") or []),
        "users": len(inventory.get("users") or []),
        "roles": len(inventory.get("roles") or []),
        "findings": severity_counts(f.severity for f in findings),
    }


def job_status(inventory: Mapping[str, Any]) -> str:
    return "partial" if inventory.get("partial") else "succeeded"


def _token(value: Any, limit: int = 100) -> str | None:
    if value is None:
        return None
    return _SAFE_TOKEN.sub("", str(value))[:limit] or None


def sanitise_errors(errors: Iterable[Any]) -> list[dict[str, str]]:
    """The scanner's per-call errors with only service, operation, code and an own-account
    resource name kept (characters an ARN or name may hold; no messages or request ids)."""
    out = []
    for e in errors:
        if not isinstance(e, Mapping):
            continue
        row = {k: _token(e.get(k)) for k in ("service", "operation", "code")}
        clean = {k: v for k, v in row.items() if v}
        resource = e.get("resource")
        if isinstance(resource, str) and resource:
            clean["resource"] = _SAFE_RESOURCE.sub("", resource)[:200]
        if clean:
            out.append(clean)
        if len(out) >= MAX_ERRORS:
            break
    return out


def error_text(operation: str | None, code: str | None) -> str:
    """The text "<Operation>: <Code>" with only safe characters, for jobs and verify results."""
    op, cd = _token(operation, 64), _token(code, 64)
    if op and cd:
        return f"{op}: {cd}"
    return cd or op or "error"


def _truncate_stray_key_ids(value: Any) -> Any:
    """Recursively cut any full AWS access key id found in a string down to its last 4.

    Defensive pass over the whole inventory so a scanner bug that leaves a whole key id in
    any string (a role's, a finding's, evidence text) does not carry it into storage. Key
    ids are not secrets, so this is a belt-and-braces net, not a strict sanitiser.
    """
    if isinstance(value, str):
        return _FULL_KEY_ID.sub(lambda m: m.group(0)[-4:], value)
    if isinstance(value, Mapping):
        return {k: _truncate_stray_key_ids(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_truncate_stray_key_ids(v) for v in value]
    return value


def sanitized_inventory(inventory: dict[str, Any]) -> dict[str, Any]:
    """A copy of the inventory that is safe to store: no full access key id survives.

    The scanner already keeps only the last 4 characters of an access key id. This guards
    against a scanner bug leaving a whole id in the inventory, which would flow into the
    findings, facts or evidence derived from it. Two passes:

    1. Every ``users[*].access_keys[*].key_id_last4`` is re-cut to its last 4 characters
       (handles a value that is over-long but does not match the key-id shape).
    2. A defensive recursive pass over the whole inventory (roles, policies, errors, reach
       and any other string) truncates a stray AKIA/ASIA key id wherever it appears.
    """
    clean = copy.deepcopy(inventory)
    for user in clean.get("users") or []:
        for key in user.get("access_keys") or []:
            last4 = key.get("key_id_last4")
            key["key_id_last4"] = str(last4)[-4:] if last4 else None
    return _truncate_stray_key_ids(clean)
