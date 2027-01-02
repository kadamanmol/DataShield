"""Pure pieces of ingest for AWS inventory schema_version 2 (docs/product/features/
wave-2-contract.md, "Backend (C2)"). Like app.cloud.mapping: no database, no FastAPI, unit
tested without PostgreSQL (tests/unit/test_cloud_mapping_v2.py).

What a v2 inventory adds to the v1 mapping (which it reuses for buckets, identities, findings):

  RDS instance      asset 'rds_instance', external_key = ARN, display_path = instance id
  KMS key           asset 'kms_key', display_path = first alias or key id; the key policy is
                    kept only as a summary (principals, whether any statement has a condition)
  CloudTrail trail  asset 'cloudtrail_trail', display_path = trail name
  bucket            v1 facts + the bucket policy (condition VALUES replaced by a marker) and
                    its KMS key ARN
  user / role       v1 facts + the permissions boundary ARN and name
  reach row         (from app.cloud.access.effective_reach, never from the scanner) access edge
                    principal -> bucket, evidence_kind 'aws_effective_access', confidence from
                    the row, evidence = via, limits, decision, policy_keys
  principal '*'     accessor 'aws_anyone', external_key '*@<cloud account id>'
  other account     accessor 'aws_external_account', external_key = its root ARN
  service principal accessor 'aws_service', external_key '<service>@<cloud account id>'
                    (reported on the bucket's reach, never a finding)

Every resource and principal carries `region` (trails: their home region) in its attributes so
the API reads them uniformly.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from app.cloud import mapping
from app.cloud.mapping import EdgeFact, external_key, sanitise_errors

SCHEMA_V2 = 2
RDS_ASSET = "rds_instance"
KMS_ASSET = "kms_key"
TRAIL_ASSET = "cloudtrail_trail"
RESOURCE_ASSETS = (RDS_ASSET, KMS_ASSET, TRAIL_ASSET)

ANYONE_ACCESSOR = "aws_anyone"
EXTERNAL_ACCESSOR = "aws_external_account"
SERVICE_ACCESSOR = "aws_service"
# A Federated (web-identity/SAML) or CanonicalUser grant we can't tie to a known account.
EXTERNAL_UNKNOWN_ACCESSOR = "aws_external_unknown"
PRINCIPAL_ACCESSORS = (
    ANYONE_ACCESSOR,
    EXTERNAL_ACCESSOR,
    SERVICE_ACCESSOR,
    EXTERNAL_UNKNOWN_ACCESSOR,
)
ACCESSOR_FOR_KIND = {
    "user": mapping.USER_ACCESSOR,
    "role": mapping.ROLE_ACCESSOR,
    "anyone": ANYONE_ACCESSOR,
    "external_account": EXTERNAL_ACCESSOR,
    "aws_service": SERVICE_ACCESSOR,
    "external_unknown": EXTERNAL_UNKNOWN_ACCESSOR,
}
KIND_FOR_ACCESSOR = {v: k for k, v in ACCESSOR_FOR_KIND.items()}

EDGE_KIND = "aws_effective_access"
EDGE_KINDS = (mapping.EDGE_KIND, EDGE_KIND)  # every kind of cloud access edge
DECISIONS = ("allowed", "conditional")
CONFIDENCES = ("effective", "inferred")
LIMIT_KEYS = ("boundary", "scp", "kms", "bucket_policy_deny")
REDACTED = "<redacted>"
MAX_VIA = 10
MAX_TEXT = 300
MAX_POLICY_KEYS = 50

_ROOT_ACCOUNT = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):root$")


def schema_version(inventory: Mapping[str, Any]) -> int:
    try:
        return int(inventory.get("schema_version") or 1)
    except (TypeError, ValueError):
        return 1


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    return str(value)[:limit]


def _statements(document: Any) -> list[Mapping[str, Any]]:
    if not isinstance(document, Mapping):
        return []
    statements = document.get("Statement") or []
    if isinstance(statements, Mapping):
        statements = [statements]
    return [s for s in statements if isinstance(s, Mapping)] if isinstance(statements, list) else []


# ---------------------------------------------------------------- policies


def redact_conditions(document: Any) -> dict[str, Any] | None:
    """A copy of a policy document whose Condition blocks keep their operators and keys but
    not their values (a condition value can be a shared secret such as an external ID)."""
    if not isinstance(document, Mapping):
        return None
    clean = copy.deepcopy(dict(document))
    statements = clean.get("Statement")
    for st in statements if isinstance(statements, list) else [statements]:
        if not isinstance(st, dict) or "Condition" not in st:
            continue
        condition = st["Condition"]
        if isinstance(condition, Mapping):
            st["Condition"] = {
                str(op): (
                    dict.fromkeys((str(k) for k in block), REDACTED)
                    if isinstance(block, Mapping)
                    else REDACTED
                )
                for op, block in condition.items()
            }
        else:
            st["Condition"] = REDACTED
    return clean


def _principals(principal: Any) -> set[tuple[str, str]]:
    if principal == "*":
        return {("AWS", "*")}
    out: set[tuple[str, str]] = set()
    if isinstance(principal, Mapping):
        for kind, values in principal.items():
            for v in values if isinstance(values, list) else [values]:
                out.add((_text(kind, 50), _text(v)))
    return out


def policy_summary(policy: Any) -> dict[str, Any] | None:
    """A key policy kept as who it names and whether it has conditions: the principals of its
    Allow statements and whether any statement has a Condition. None when it was not read
    (AWS-managed keys have no policy in the inventory)."""
    if not isinstance(policy, Mapping):
        return None
    principals: set[tuple[str, str]] = set()
    has_conditions = False
    for st in _statements(policy):
        if st.get("Condition"):
            has_conditions = True
        if st.get("Effect") == "Allow":
            principals |= _principals(st.get("Principal"))
    return {
        "principals": [{"type": t, "value": v} for t, v in sorted(principals)],
        "has_conditions": has_conditions,
    }


# ---------------------------------------------------------------- buckets and identities


def bucket_attributes(bucket: Mapping[str, Any]) -> dict[str, Any]:
    """v1 bucket facts + the bucket policy (conditions redacted) and its KMS key.
    policy_read is False when the scanner could not read the policy (key absent)."""
    attrs = mapping.bucket_attributes(bucket)
    attrs["policy"] = redact_conditions(bucket.get("policy"))
    attrs["policy_read"] = "policy" in bucket
    attrs["kms_key_arn"] = bucket.get("kms_key_arn")
    return attrs


def bucket_rows(inventory: Mapping[str, Any], base: Mapping[str, Any]) -> list[dict[str, Any]]:
    by_key = {
        external_key(b["arn"]): b
        for b in inventory.get("buckets") or []
        if isinstance(b, Mapping) and isinstance(b.get("arn"), str) and b["arn"]
    }
    rows = mapping.bucket_rows(inventory, base)
    for row in rows:
        row["attributes"] = bucket_attributes(by_key[row["external_key"]])
    return rows


def _boundary_name(arn: Any, policies: Mapping[str, Any]) -> str | None:
    if not isinstance(arn, str) or not arn:
        return None
    policy = policies.get(arn)
    name = policy.get("name") if isinstance(policy, Mapping) else None
    return name if isinstance(name, str) and name else arn.rsplit("/", 1)[-1]


def identity_rows(inventory: Mapping[str, Any], base: Mapping[str, Any]) -> list[dict[str, Any]]:
    """v1 identity rows + permissions_boundary_arn / permissions_boundary_name."""
    policies = inventory.get("policies") or {}
    by_key = {
        external_key(i["arn"]): i
        for kind in ("users", "roles")
        for i in inventory.get(kind) or []
        if isinstance(i, Mapping) and isinstance(i.get("arn"), str) and i["arn"]
    }
    rows = mapping.identity_rows(inventory, base)
    for row in rows:
        ident = by_key[row["external_key"]]
        boundary = ident.get("permissions_boundary_arn")
        row["attributes"]["permissions_boundary_arn"] = boundary
        row["attributes"]["permissions_boundary_name"] = _boundary_name(boundary, policies)
    return rows


# ---------------------------------------------------------------- RDS, KMS, CloudTrail

RDS_FACTS = (
    "id",
    "engine",
    "publicly_accessible",
    "storage_encrypted",
    "kms_key_arn",
    "backup_retention_days",
    "deletion_protection",
    "iam_auth_enabled",
    "tags",
)
KMS_FACTS = ("id", "manager", "state", "rotation_enabled", "aliases")
TRAIL_FACTS = (
    "name",
    "home_region",
    "is_multi_region",
    "is_logging",
    "log_file_validation",
    "kms_key_arn",
    "s3_bucket_name",
    "has_management_events",
)


def rds_attributes(db: Mapping[str, Any]) -> dict[str, Any]:
    attrs = {"arn": db.get("arn"), "region": db.get("region"), **{k: db.get(k) for k in RDS_FACTS}}
    attrs["errors"] = sanitise_errors(db.get("errors") or [])
    return attrs


def kms_attributes(key: Mapping[str, Any]) -> dict[str, Any]:
    attrs = {
        "arn": key.get("arn"),
        "region": key.get("region"),
        **{k: key.get(k) for k in KMS_FACTS},
    }
    attrs["policy_summary"] = policy_summary(key.get("policy"))
    attrs["errors"] = sanitise_errors(key.get("errors") or [])
    return attrs


def trail_attributes(trail: Mapping[str, Any]) -> dict[str, Any]:
    attrs = {"arn": trail.get("arn"), "region": trail.get("home_region")}
    attrs.update({k: trail.get(k) for k in TRAIL_FACTS})
    attrs["errors"] = sanitise_errors(trail.get("errors") or [])
    return attrs


def _kms_name(key: Mapping[str, Any]) -> str | None:
    aliases = [a for a in key.get("aliases") or [] if isinstance(a, str) and a]
    return sorted(aliases)[0] if aliases else key.get("id")


RESOURCES = (
    # inventory list, asset type, attributes, display name
    ("rds_instances", RDS_ASSET, rds_attributes, lambda r: r.get("id")),
    ("kms_keys", KMS_ASSET, kms_attributes, _kms_name),
    ("trails", TRAIL_ASSET, trail_attributes, lambda r: r.get("name")),
)


def resource_rows(inventory: Mapping[str, Any], base: Mapping[str, Any]) -> list[dict[str, Any]]:
    """One asset row per RDS instance, KMS key and trail (by ARN), sorted by key."""
    rows: dict[str, dict[str, Any]] = {}
    for field_name, asset_type, attributes, name_of in RESOURCES:
        for item in inventory.get(field_name) or []:
            if not isinstance(item, Mapping):
                continue
            arn = item.get("arn")
            if not isinstance(arn, str) or not arn:
                continue
            name = name_of(item)
            key = external_key(arn)
            rows[key] = {
                **base,
                "asset_type": asset_type,
                "external_key": key,
                "display_path": name if isinstance(name, str) and name else arn,
                "parent_asset_id": None,
                "attributes": attributes(item),
            }
    return [rows[k] for k in sorted(rows)]


def seen_subjects(inventory: Mapping[str, Any]) -> set[str]:
    """v1's seen subjects + the RDS instances, KMS keys and trails this inventory read."""
    seen = mapping.seen_subjects(inventory)
    for field_name, *_ in RESOURCES:
        for item in inventory.get(field_name) or []:
            if isinstance(item, Mapping) and isinstance(item.get("arn"), str):
                seen.add(item["arn"])
    return seen


def summary(inventory: Mapping[str, Any], findings: Iterable[Any]) -> dict[str, Any]:
    """scan_jobs.summary for v2: v1's counts + databases, keys and trails."""
    out = mapping.summary(inventory, findings)
    out["databases"] = len(inventory.get("rds_instances") or [])
    out["keys"] = len(inventory.get("kms_keys") or [])
    out["trails"] = len(inventory.get("trails") or [])
    return out


# ---------------------------------------------------------------- effective reach


def reach_dict(row: Any) -> dict[str, Any] | None:
    """A reach row as the contract's JSON: the engine's ReachRow.to_dict(), or a dict."""
    if hasattr(row, "to_dict"):
        row = row.to_dict()
    return dict(row) if isinstance(row, Mapping) else None


def principal_kind(row: Mapping[str, Any]) -> str | None:
    kind = row.get("principal_kind")
    return kind if kind in ACCESSOR_FOR_KIND else None


def account_of(principal_arn: str) -> str | None:
    m = _ROOT_ACCOUNT.match(principal_arn)
    return m.group(1) if m else None


def principal_key(principal_arn: str, kind: str, cloud_account_id: Any) -> str:
    """The accessor external_key of a reach row's principal. Anyone, services and
    federated/unknown principals are per connected account; another account is its root ARN;
    users and roles are their ARN."""
    if kind == "anyone":
        return f"*@{cloud_account_id}"
    if kind in ("aws_service", "external_unknown"):
        return external_key(f"{principal_arn}@{cloud_account_id}")
    return external_key(principal_arn)


def _principal_name(principal_arn: str, kind: str) -> str:
    if kind == "anyone":
        return "Anyone"
    if kind == "external_account":
        account = account_of(principal_arn)
        return f"AWS account {account}" if account else principal_arn[:200]
    if kind == "external_unknown":
        return f"External ({principal_arn[:180]})"
    return principal_arn[:200]


def principal_rows(
    reach: Iterable[Mapping[str, Any]], base: Mapping[str, Any], cloud_account_id: Any
) -> list[dict[str, Any]]:
    """Accessor rows for the principals that are not IAM identities of the account: anyone,
    other accounts, AWS services and federated/unknown principals. Sorted by key."""
    rows: dict[str, dict[str, Any]] = {}
    for r in reach:
        kind, arn = principal_kind(r), r.get("principal_arn")
        if kind in ("user", "role") or kind is None or not isinstance(arn, str):
            continue
        key = principal_key(arn, kind, cloud_account_id)
        rows[key] = {
            **base,
            "accessor_type": ACCESSOR_FOR_KIND[kind],
            "name": _principal_name(arn, kind),
            "product": mapping.PROVIDER,
            "version": None,
            "external_key": key,
            "can_send_out": None,
            "attributes": {
                "arn": arn[:MAX_TEXT],
                "principal_kind": kind,
                "account_id": account_of(arn) if kind == "external_account" else None,
            },
        }
    return [rows[k] for k in sorted(rows)]


def _limits(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping):
        return {}
    return {k: _text(value[k], 30) for k in LIMIT_KEYS if value.get(k) is not None}


def _rank(row: Mapping[str, Any]) -> tuple:
    """Best row first: allowed before conditional, effective before inferred, shortest path."""
    via = row.get("via") or []
    return (
        row.get("decision") != "allowed",
        row.get("confidence") != "effective",
        len(via),
        [str(v) for v in via],
    )


def effective_edge_facts(
    reach: Iterable[Mapping[str, Any]],
    identity_keys: set[str],
    bucket_keys: set[str],
    cloud_account_id: Any,
) -> list[EdgeFact]:
    """One edge per (principal, bucket) from the engine's reach rows, sorted by keys.

    Several rows for one pair (several paths) merge: read/write if any row grants it,
    'allowed' if any row is, 'effective' if any row is; via and limits come from the best
    row, policy keys from all. Rows of users or roles not in the inventory, of buckets not in
    it, or granting neither read nor write are skipped.
    """
    groups: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for r in reach:
        kind, arn, bucket = principal_kind(r), r.get("principal_arn"), r.get("bucket_arn")
        if kind is None or not isinstance(arn, str) or not isinstance(bucket, str):
            continue
        if not (r.get("can_read") or r.get("can_write")):
            continue
        akey, bkey = principal_key(arn, kind, cloud_account_id), external_key(bucket)
        if bkey not in bucket_keys or (kind in ("user", "role") and akey not in identity_keys):
            continue
        groups.setdefault((akey, bkey), []).append(r)

    facts = []
    for (akey, bkey), rows in sorted(groups.items()):
        best = min(rows, key=_rank)
        decision = "allowed" if any(r.get("decision") == "allowed" for r in rows) else "conditional"
        confidence = (
            "effective" if any(r.get("confidence") == "effective" for r in rows) else "inferred"
        )
        keys = sorted({_text(k) for r in rows for k in r.get("policy_keys") or []})
        facts.append(
            EdgeFact(
                accessor_key=akey,
                asset_key=bkey,
                can_read=any(bool(r.get("can_read")) for r in rows),
                can_write=any(bool(r.get("can_write")) for r in rows),
                evidence={
                    "principal_kind": principal_kind(best),
                    "principal_arn": _text(best["principal_arn"]),
                    "decision": decision,
                    "via": [_text(v) for v in (best.get("via") or [])[:MAX_VIA]],
                    "limits": _limits(best.get("limits")),
                    "policy_keys": keys[:MAX_POLICY_KEYS],
                    "conditional": decision != "allowed",
                    "paths": len(rows),
                },
                confidence=confidence,
                evidence_kind=EDGE_KIND,
            )
        )
    return facts


# ---------------------------------------------------------------- reading edges back


@dataclass(frozen=True)
class StoredEdge:
    """One open access edge as read back for the API (either edge kind)."""

    accessor_id: Any
    name: str
    accessor_type: str
    accessor_arn: str | None
    can_read: bool
    can_write: bool
    evidence_kind: str
    evidence: Mapping[str, Any] | None
    confidence: str


def reach_out(edge: StoredEdge, bucket_arn: str) -> dict[str, Any]:
    """An edge in the contract's reach-row shape. A v1 edge (attached policies only) reads as
    via ['identity_policy'], confidence 'inferred', limits unknown."""
    ev = edge.evidence or {}
    kind = ev.get("principal_kind") or KIND_FOR_ACCESSOR.get(edge.accessor_type, "user")
    if edge.evidence_kind == EDGE_KIND:
        decision = ev.get("decision") if ev.get("decision") in DECISIONS else "conditional"
        via = [str(v) for v in ev.get("via") or []]
        limits = dict(ev.get("limits") or {})
    else:
        decision = "conditional" if ev.get("conditional") else "allowed"
        via = ["identity_policy"]
        limits = {"boundary": "unknown", "scp": "not_available", "kms": "unknown"}
    return {
        "accessor_id": edge.accessor_id,
        "name": edge.name,
        "principal_arn": ev.get("principal_arn") or edge.accessor_arn or edge.name,
        "principal_kind": kind,
        "bucket_arn": bucket_arn,
        "can_read": edge.can_read,
        "can_write": edge.can_write,
        "decision": decision,
        "via": via,
        "policy_keys": [str(k) for k in ev.get("policy_keys") or []],
        "limits": limits,
        "confidence": edge.confidence if edge.confidence in CONFIDENCES else "inferred",
    }


def prefer_effective(edges: Iterable[StoredEdge]) -> list[StoredEdge]:
    """One edge per accessor: the engine's edge wins over a v1 edge left from an older scan."""
    best: dict[Any, StoredEdge] = {}
    for e in edges:
        current = best.get(e.accessor_id)
        if current is None or (current.evidence_kind != EDGE_KIND and e.evidence_kind == EDGE_KIND):
            best[e.accessor_id] = e
    return list(best.values())
