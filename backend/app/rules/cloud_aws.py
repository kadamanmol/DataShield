"""AWS account rules engine (rules files cloud_aws_v1.json and cloud_aws_v2.json).

Pure: reads the scanner's inventory dict (schema_version 1, docs/product/features/
aws-scanner-v1.md, or 2, docs/product/features/wave-2-contract.md) and returns findings. No database, no network, standard library only. The
backend worker stores the result (dedup, reopen, resolve) the way the device rules do.

  AWS-S3-001   bucket is public (policy or ACL) and not blocked        bucket    high
  AWS-S3-002   public access not fully blocked (and not AWS-S3-001)    bucket    medium
  AWS-S3-003   versioning not Enabled                                  bucket    low
  AWS-S3-004   server access logging off                               bucket    low
  AWS-IAM-001  a policy allows "*" on "*"                              user/role high
  AWS-IAM-002  trust policy lets anyone, or another account without
               an sts:ExternalId condition, assume the role            role      high/medium
  AWS-IAM-003  active key never used and > 90 days old, or last used
               > 90 days ago                                           user+key  medium
  AWS-IAM-004  active key > 90 days old (and not AWS-IAM-003)          user+key  low
  AWS-IAM-005  console password and no MFA                             user      medium
  AWS-ROOT-001 root has active access keys / root has no MFA           account   high (each)

Rules v2 (cloud_aws_v2.json). RDS, KMS and CloudTrail rules run on schema_version 2
inventories only; the ACCESS rules only when the effective access engine's rows are passed
as `reach` (app.cloud.access.effective_reach), whatever the schema version.

  AWS-RDS-001    publicly_accessible                                   database  high
  AWS-RDS-002    storage not encrypted                                 database  medium
  AWS-RDS-003    backup_retention_days == 0                            database  medium
  AWS-KMS-001    enabled customer key with rotation off                key       low
  AWS-KMS-002    key policy Allow to "*" with no Condition             key       high
  AWS-CT-001     no trail that is multi-region, logging and records
                 management events                                     account   high
  AWS-CT-002     a logging trail with log file validation off          trail     low
  AWS-ACCESS-001 reach row: anyone can read, allowed (not conditional) bucket    high
  AWS-ACCESS-002 reach row: another account can read                   bucket    medium

AWS-ACCESS-001 replaces AWS-S3-001 (and AWS-S3-002) for the same bucket. It does not fire
while restrict_public_buckets is on for the bucket or the account (S3 then ignores the
public grant), the same setting AWS-S3-001 honours.

A value the scanner could not read is null. A rule never fires on a null: the rule and the
subject go into Evaluation.unknowns instead, so the page can say what could not be checked.
One reading follows the AWS API rather than that rule: an access key's "last_used_at" of null
means the key was never used (AWS returns no date for such a key); only a missing field
means "not read".

details hold the evidence shown on the page (settings, policy keys, key last 4 and dates, the
trust statement's principal). They never hold a policy document, a condition value (an
external ID is a shared secret) or a full access key id.
"""

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from app.rules.catalog import CLOUD_AWS_RULES, CLOUD_AWS_V2_RULES, CloudRule

# The severity logic each rule names in the rules file; the file and this engine must agree.
SEVERITY_LOGIC = {
    "AWS-S3-001": "high",
    "AWS-S3-002": "medium",
    "AWS-S3-003": "low",
    "AWS-S3-004": "low",
    "AWS-IAM-001": "high",
    "AWS-IAM-002": "high_if_anyone_medium_if_other_account",
    "AWS-IAM-003": "medium",
    "AWS-IAM-004": "low",
    "AWS-IAM-005": "medium",
    "AWS-ROOT-001": "high",
}
if {r.id: r.severity for r in CLOUD_AWS_RULES.values()} != SEVERITY_LOGIC:
    raise RuntimeError("cloud_aws_v1.json does not match the rules engine")
SEVERITY_LOGIC_V2 = {
    **SEVERITY_LOGIC,
    "AWS-RDS-001": "high",
    "AWS-RDS-002": "medium",
    "AWS-RDS-003": "medium",
    "AWS-KMS-001": "low",
    "AWS-KMS-002": "high",
    "AWS-CT-001": "high",
    "AWS-CT-002": "low",
    "AWS-ACCESS-001": "high",
    "AWS-ACCESS-002": "medium",
}
if {r.id: r.severity for r in CLOUD_AWS_V2_RULES.values()} != SEVERITY_LOGIC_V2:
    raise RuntimeError("cloud_aws_v2.json does not match the rules engine")

KEY_MAX_AGE = timedelta(days=90)
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
PUBLIC_BLOCK_SETTINGS = (
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
)
ASSUME_ACTIONS = ("sts:assumerole", "sts:assumerolewithsaml", "sts:assumerolewithwebidentity")
_PRINCIPAL_ACCOUNT = re.compile(r"^arn:aws[a-z-]*:(?:iam|sts)::(\d{12}):")
_ACCOUNT_ID = re.compile(r"^\d{12}$")
_PARTITION = re.compile(r"^arn:(aws[a-z-]*):")
_SERVICE_LINKED_PATH = ":role/aws-service-role/"


@dataclass(frozen=True)
class CloudFinding:
    rule_id: str
    rule_version: str
    severity: str  # "high" | "medium" | "low"
    title: str
    subject_arn: str
    subject_kind: str  # "bucket" | "user" | "role" | "account" | "database" | "key" | "trail"
    key_last4: str | None
    details: dict[str, Any]
    fix: str
    dedup_subject: str  # the backend hashes this with the organization id


@dataclass(frozen=True)
class Unknown:
    """A rule that could not be checked for one subject because a value was not read."""

    rule_id: str
    subject_arn: str | None
    subject_kind: str
    key_last4: str | None
    reason: str


@dataclass(frozen=True)
class Evaluation:
    findings: list[CloudFinding] = field(default_factory=list)
    unknowns: list[Unknown] = field(default_factory=list)


def dedup_subject(rule_id: str, subject_arn: str, key_last4: str | None = None) -> str:
    parts = [rule_id, subject_arn] + ([key_last4] if key_last4 else [])
    return "\x00".join(parts)


# ---------------------------------------------------------------- three-valued logic
# True / False / None (not read). None only wins where the known values can't decide.


def _and(*values: bool | None) -> bool | None:
    if any(v is False for v in values):
        return False
    return None if any(v is None for v in values) else True


def _or(*values: bool | None) -> bool | None:
    if any(v is True for v in values):
        return True
    return None if any(v is None for v in values) else False


def _not(value: bool | None) -> bool | None:
    return None if value is None else not value


def _flag(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


# ---------------------------------------------------------------- policy helpers


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, list | tuple) else [value]


def _document(document: Any) -> dict[str, Any] | None:
    """The policy document as a dict, or None when it is missing or unreadable."""
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except ValueError:
            return None
    return document if isinstance(document, dict) else None


def _statements(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for s in _as_list(document.get("Statement")) if isinstance(s, dict)]


def _admin_statements(document: Any) -> list[bool] | None:
    """One entry per statement granting full admin: True when it has a Condition.

    None when the document can't be read.
    """
    doc = _document(document)
    if doc is None:
        return None
    grants = []
    for st in _statements(doc):
        if st.get("Effect") != "Allow" or "NotAction" in st:
            continue
        if "*" in _as_list(st.get("Action")) and "*" in _as_list(st.get("Resource")):
            grants.append(bool(st.get("Condition")))
    return grants


def policy_grants_full_admin(document: Any) -> bool:
    """True when an Allow statement has Action "*" and Resource "*" and no NotAction.

    Fields may be a string or a list. A statement with a Condition still counts (the caller
    marks it conditional). An unreadable document is not admin.
    """
    return bool(_admin_statements(document))


def _wildcard(pattern: str) -> re.Pattern[str]:
    return re.compile(
        "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern.lower())
        + r"\Z"
    )


def _allows_assume(statement: dict[str, Any]) -> bool:
    if "NotAction" in statement:
        # Allow everything except the listed actions: assume is allowed unless excluded.
        excluded = [_wildcard(a) for a in _as_list(statement["NotAction"]) if isinstance(a, str)]
        return any(not any(p.match(a) for p in excluded) for a in ASSUME_ACTIONS)
    patterns = [_wildcard(a) for a in _as_list(statement.get("Action")) if isinstance(a, str)]
    return any(p.match(a) for p in patterns for a in ASSUME_ACTIONS)


def _condition_keys(condition: Any) -> list[str]:
    """Condition operators and keys ("StringEquals sts:ExternalId"), never their values."""
    if not isinstance(condition, dict):
        return []
    out = []
    for op, block in condition.items():
        if isinstance(block, dict):
            out.extend(f"{op} {key}" for key in block)
    return sorted(out)


def _has_external_id(condition: Any) -> bool:
    if not isinstance(condition, dict):
        return False
    return any(
        isinstance(block, dict) and any(str(k).lower() == "sts:externalid" for k in block)
        for block in condition.values()
    )


def _principal_account(value: str) -> str | None:
    if _ACCOUNT_ID.match(value):
        return value
    m = _PRINCIPAL_ACCOUNT.match(value)
    return m.group(1) if m else None


def _trust_risk(
    trust_policy: Any, own_account_id: str | None
) -> tuple[str | None, dict[str, Any], list[str]]:
    """(severity or None, evidence, reasons something could not be told)."""
    doc = _document(trust_policy)
    if doc is None:
        return None, {}, ["trust policy not read"]
    principals: list[dict[str, Any]] = []
    unknown: list[str] = []
    for st in _statements(doc):
        if st.get("Effect") != "Allow" or not _allows_assume(st):
            continue
        condition = st.get("Condition")
        base = {
            "external_id_condition": _has_external_id(condition),
            "conditional": bool(condition),
            "condition_keys": _condition_keys(condition),
        }
        if "NotPrincipal" in st:
            principals.append({"principal": "NotPrincipal", "reason": "anyone", **base})
            continue
        principal = st.get("Principal")
        if principal == "*":
            principals.append({"principal": "*", "reason": "anyone", **base})
            continue
        if not isinstance(principal, dict):
            continue
        # Service, Federated and CanonicalUser principals are not findings.
        for value in _as_list(principal.get("AWS")):
            if not isinstance(value, str):
                continue
            if value == "*":
                principals.append({"principal": "*", "reason": "anyone", **base})
                continue
            account = _principal_account(value)
            if account is None:
                unknown.append("trust principal is not an account or ARN")
                continue
            if own_account_id is None:
                unknown.append("own account id not read")
                continue
            if account == own_account_id or base["external_id_condition"]:
                continue
            principals.append(
                {"principal": value, "reason": "other_account", "account_id": account, **base}
            )
    if not principals:
        return None, {}, unknown
    anyone = any(p["reason"] == "anyone" for p in principals)
    principals.sort(key=lambda p: (p["reason"], p["principal"]))
    return ("high" if anyone else "medium"), {"principals": principals}, unknown


def trust_risk(trust_policy: Any, own_account_id: str | None) -> tuple[str | None, dict]:
    """AWS-IAM-002 for one trust policy: (severity or None, evidence).

    Principal "*" or {"AWS": "*"} -> "high"; another account's root or ARN without an
    sts:ExternalId condition -> "medium"; the same account, services and federated principals
    are not findings. Evidence lists the principals that made it a finding, and, under
    "unknown", what could not be told (when nothing else fired).
    """
    severity, evidence, unknown = _trust_risk(trust_policy, own_account_id)
    if severity is None and unknown:
        evidence = {"unknown": sorted(set(unknown))}
    return severity, evidence


# ---------------------------------------------------------------- dates


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- the engine


class _Collector:
    def __init__(self) -> None:
        self.findings: list[CloudFinding] = []
        self.unknowns: list[Unknown] = []

    def add(
        self,
        rule_id: str,
        severity: str,
        subject_arn: str,
        subject_kind: str,
        details: dict[str, Any],
        *,
        key_last4: str | None = None,
        problem: str | None = None,
    ) -> None:
        rule: CloudRule = CLOUD_AWS_V2_RULES[rule_id]  # v1 rules are the same in both files
        extra = problem or key_last4
        self.findings.append(
            CloudFinding(
                rule_id=rule_id,
                rule_version=rule.version,
                severity=severity,
                title=rule.title,
                subject_arn=subject_arn,
                subject_kind=subject_kind,
                key_last4=key_last4,
                details=details,
                fix=rule.fix,
                dedup_subject=dedup_subject(rule_id, subject_arn, extra),
            )
        )

    def unknown(
        self,
        rule_id: str,
        subject_arn: str | None,
        subject_kind: str,
        reason: str,
        key_last4: str | None = None,
    ) -> None:
        self.unknowns.append(Unknown(rule_id, subject_arn, subject_kind, key_last4, reason))


def _block_settings(pab: Any) -> dict[str, bool | None] | None:
    if not isinstance(pab, Mapping):
        return None
    return {k: _flag(pab.get(k)) for k in PUBLIC_BLOCK_SETTINGS}


def _setting(pab: dict[str, bool | None] | None, key: str) -> bool | None:
    return None if pab is None else pab[key]


def _fully_blocked(pab: dict[str, bool | None] | None) -> bool | None:
    return None if pab is None else _and(*pab.values())


def _buckets(inv: Mapping[str, Any], out: _Collector) -> None:
    account = inv.get("account") or {}
    account_pab = _block_settings(account.get("s3_public_access_block"))
    for b in inv.get("buckets") or []:
        arn = b.get("arn") or (f"arn:aws:s3:::{b['name']}" if b.get("name") else None)
        if arn is None:
            continue
        pab = _block_settings(b.get("public_access_block"))
        policy_public = _flag(b.get("policy_is_public"))
        acl_public = _flag(b.get("acl_public"))
        setting_evidence = {
            "bucket_public_access_block": pab,
            "account_public_access_block": account_pab,
        }

        # A public policy is cut off by restrict_public_buckets, a public ACL by
        # ignore_public_acls, at either level.
        via_policy = _and(
            policy_public,
            _not(
                _or(
                    _setting(pab, "restrict_public_buckets"),
                    _setting(account_pab, "restrict_public_buckets"),
                )
            ),
        )
        via_acl = _and(
            acl_public,
            _not(
                _or(
                    _setting(pab, "ignore_public_acls"),
                    _setting(account_pab, "ignore_public_acls"),
                )
            ),
        )
        public = _or(via_policy, via_acl)
        blocked = _or(_fully_blocked(pab), _fully_blocked(account_pab))
        if public is True:
            out.add(
                "AWS-S3-001",
                "high",
                arn,
                "bucket",
                {
                    "exposed_via": [
                        n for n, v in (("policy", via_policy), ("acl", via_acl)) if v is True
                    ],
                    "policy_is_public": policy_public,
                    "acl_public": acl_public,
                    **setting_evidence,
                },
            )
        elif public is None:
            out.unknown(
                "AWS-S3-001", arn, "bucket", "public policy, ACL or block settings not read"
            )

        if public is not True:
            if blocked is False:
                out.add("AWS-S3-002", "medium", arn, "bucket", dict(setting_evidence))
            elif blocked is None:
                if public is None:
                    # Nothing that decides exposure could be read (neither the policy/ACL nor
                    # the block settings) — typically a throttled bucket on a first scan. We
                    # cannot tell whether it is public, so surface it as a medium finding
                    # rather than hide it; a later clean scan resolves it if it turns out not
                    # to be public. (A bucket known not public keeps the plain unknown.)
                    out.add(
                        "AWS-S3-002",
                        "medium",
                        arn,
                        "bucket",
                        {
                            "public_access": "unknown",
                            "policy_is_public": policy_public,
                            "acl_public": acl_public,
                            **setting_evidence,
                        },
                    )
                else:
                    out.unknown(
                        "AWS-S3-002", arn, "bucket", "public access block settings not read"
                    )

        versioning = b.get("versioning")
        if versioning is None:
            out.unknown("AWS-S3-003", arn, "bucket", "versioning not read")
        elif versioning != "Enabled":
            out.add("AWS-S3-003", "low", arn, "bucket", {"versioning": versioning})

        logging_enabled = _flag(b.get("logging_enabled"))
        if logging_enabled is None:
            out.unknown("AWS-S3-004", arn, "bucket", "access logging not read")
        elif logging_enabled is False:
            out.add("AWS-S3-004", "low", arn, "bucket", {"logging_enabled": False})


def _policy_grants(
    holder: Mapping[str, Any], via: str, policies: Mapping[str, Any]
) -> tuple[list[dict[str, Any]], list[str]]:
    """Admin grants in one holder's (user, group or role) attached and inline policies."""
    grants: list[dict[str, Any]] = []
    unknown: list[str] = []
    for kind, field_name in (
        ("attached", "attached_policy_arns"),
        ("inline", "inline_policy_keys"),
    ):
        keys = holder.get(field_name)
        if keys is None:
            unknown.append(f"{via}: {kind} policies not read")
            continue
        for key in keys:
            policy = policies.get(key)
            statements = _admin_statements(policy.get("document")) if policy else None
            if statements is None:
                unknown.append(f"{via}: policy {key} not read")
                continue
            if statements:
                grants.append(
                    {
                        "policy_key": key,
                        "policy_name": policy.get("name"),
                        "aws_managed": policy.get("aws_managed"),
                        "kind": kind,
                        "via": via,
                        "conditional": all(statements),
                    }
                )
    return grants, unknown


def _admin(
    out: _Collector,
    arn: str,
    kind: str,
    grants: list[dict[str, Any]],
    unknown: list[str],
) -> None:
    if grants:
        grants.sort(key=lambda g: (g["via"], g["policy_key"]))
        details = {"grants": grants, "conditional": all(g["conditional"] for g in grants)}
        out.add("AWS-IAM-001", "high", arn, kind, details)
    elif unknown:
        out.unknown("AWS-IAM-001", arn, kind, "; ".join(sorted(set(unknown))))


def _users(inv: Mapping[str, Any], now: datetime, out: _Collector) -> None:
    policies = inv.get("policies") or {}
    groups = {g.get("name"): g for g in inv.get("groups") or [] if isinstance(g, Mapping)}
    for u in inv.get("users") or []:
        arn = u.get("arn")
        if not arn or arn.endswith(":root"):
            continue

        grants, unknown = _policy_grants(u, "user", policies)
        member_of = u.get("groups")
        if member_of is None:
            unknown.append("group membership not read")
        for name in sorted(member_of or []):
            group = groups.get(name)
            if group is None:
                unknown.append(f"group {name} not read")
                continue
            g_grants, g_unknown = _policy_grants(group, f"group:{name}", policies)
            grants += g_grants
            unknown += g_unknown
        _admin(out, arn, "user", grants, unknown)

        password = _flag(u.get("password_enabled"))
        mfa = _flag(u.get("mfa_active"))
        no_mfa_console = _and(password, _not(mfa))
        if no_mfa_console is True:
            out.add(
                "AWS-IAM-005",
                "medium",
                arn,
                "user",
                {"password_enabled": True, "mfa_active": False},  # nosec B105 - flags, not a password
            )
        elif no_mfa_console is None:
            out.unknown("AWS-IAM-005", arn, "user", "password or MFA status not read")

        _keys(u, arn, now, out)


def _keys(user: Mapping[str, Any], arn: str, now: datetime, out: _Collector) -> None:
    keys = user.get("access_keys")
    if keys is None:
        out.unknown("AWS-IAM-003", arn, "user", "access keys not read")
        out.unknown("AWS-IAM-004", arn, "user", "access keys not read")
        return
    for key in keys:
        last4 = key.get("key_id_last4")
        status = key.get("status")
        if status is not None and status != "Active":
            continue
        reason = None
        if not last4:
            reason = "access key id not read"
        elif status is None:
            reason = "access key status not read"
        created = _parse_time(key.get("created_at"))
        if reason is None and created is None:
            reason = "access key creation date not read"
        last_used_raw = key.get("last_used_at")
        last_used = _parse_time(last_used_raw)
        if reason is None and "last_used_at" not in key:
            reason = "access key last use not read"
        elif reason is None and last_used_raw is not None and last_used is None:
            reason = "access key last use not readable"
        if reason is not None:
            out.unknown("AWS-IAM-003", arn, "user", reason, last4 or None)
            out.unknown("AWS-IAM-004", arn, "user", reason, last4 or None)
            continue

        age = now - created
        details: dict[str, Any] = {
            "key_last4": last4,
            "status": status,
            "created_at": _iso(created),
            "age_days": age.days,
            "last_used_at": _iso(last_used) if last_used else None,
        }
        if last_used is None:
            unused = age > KEY_MAX_AGE
        else:
            details["days_since_last_use"] = (now - last_used).days
            unused = now - last_used > KEY_MAX_AGE
        if unused:
            details["never_used"] = last_used is None
            out.add("AWS-IAM-003", "medium", arn, "user", details, key_last4=last4)
        elif age > KEY_MAX_AGE:
            out.add("AWS-IAM-004", "low", arn, "user", details, key_last4=last4)


def _roles(inv: Mapping[str, Any], out: _Collector) -> None:
    policies = inv.get("policies") or {}
    own = inv.get("account_id")
    own = own if isinstance(own, str) and _ACCOUNT_ID.match(own) else None
    for r in inv.get("roles") or []:
        arn = r.get("arn")
        if not arn:
            continue

        service_linked = _flag(r.get("service_linked"))
        if service_linked is None and _SERVICE_LINKED_PATH in arn:
            service_linked = True  # the ARN path says so
        grants, unknown = _policy_grants(r, "role", policies)
        if service_linked is None:
            if grants:
                out.unknown("AWS-IAM-001", arn, "role", "service-linked flag not read")
        elif not service_linked:
            _admin(out, arn, "role", grants, unknown)

        severity, evidence, trust_unknown = _trust_risk(r.get("trust_policy"), own)
        if severity is not None:
            out.add("AWS-IAM-002", severity, arn, "role", evidence)
        elif trust_unknown:
            out.unknown("AWS-IAM-002", arn, "role", "; ".join(sorted(set(trust_unknown))))


def _partition(inv: Mapping[str, Any]) -> str:
    arns: Iterable[Any] = (
        x.get("arn") for kind in ("users", "roles", "groups") for x in inv.get(kind) or []
    )
    for arn in arns:
        m = _PARTITION.match(arn) if isinstance(arn, str) else None
        if m:
            return m.group(1)
    return "aws"


def _root(inv: Mapping[str, Any], out: _Collector) -> None:
    account_id = inv.get("account_id")
    if not isinstance(account_id, str) or not _ACCOUNT_ID.match(account_id):
        out.unknown("AWS-ROOT-001", None, "account", "account id not read")
        return
    arn = f"arn:{_partition(inv)}:iam::{account_id}:root"
    root = (inv.get("account") or {}).get("root")
    root = root if isinstance(root, Mapping) else {}

    keys = _flag(root.get("access_keys_active"))
    if keys is True:
        details = {"problem": "access_keys", "access_keys_active": True}
        out.add("AWS-ROOT-001", "high", arn, "account", details, problem="access_keys")
    elif keys is None:
        out.unknown("AWS-ROOT-001", arn, "account", "root access keys not read")

    mfa = _flag(root.get("mfa_active"))
    if mfa is False:
        details = {"problem": "no_mfa", "mfa_active": False}
        out.add("AWS-ROOT-001", "high", arn, "account", details, problem="no_mfa")
    elif mfa is None:
        out.unknown("AWS-ROOT-001", arn, "account", "root MFA status not read")


# ---------------------------------------------------------------- rules v2: RDS, KMS, CloudTrail


def _schema_version(inv: Mapping[str, Any]) -> int:
    v = inv.get("schema_version")
    return v if isinstance(v, int) else 1


def _rds(inv: Mapping[str, Any], out: _Collector) -> None:
    instances = inv.get("rds_instances")
    if not isinstance(instances, list):
        for rule_id in ("AWS-RDS-001", "AWS-RDS-002", "AWS-RDS-003"):
            out.unknown(rule_id, None, "database", "database instances not read")
        return
    for db in instances:
        arn = db.get("arn") if isinstance(db, Mapping) else None
        if not arn:
            continue
        base = {"db_id": db.get("id"), "engine": db.get("engine"), "region": db.get("region")}
        public = _flag(db.get("publicly_accessible"))
        if public is True:
            out.add("AWS-RDS-001", "high", arn, "database", {**base, "publicly_accessible": True})
        elif public is None:
            out.unknown("AWS-RDS-001", arn, "database", "public accessibility not read")
        encrypted = _flag(db.get("storage_encrypted"))
        if encrypted is False:
            out.add("AWS-RDS-002", "medium", arn, "database", {**base, "storage_encrypted": False})
        elif encrypted is None:
            out.unknown("AWS-RDS-002", arn, "database", "storage encryption not read")
        retention = db.get("backup_retention_days")
        if isinstance(retention, bool) or not isinstance(retention, int):
            out.unknown("AWS-RDS-003", arn, "database", "backup retention not read")
        elif retention == 0:
            out.add("AWS-RDS-003", "medium", arn, "database", {**base, "backup_retention_days": 0})


def _open_key_statements(policy: Any) -> list[dict[str, Any]] | None:
    """Allow statements of a key policy that name anyone ("*", {"AWS": "*"} or NotPrincipal)
    with no Condition: their Sid and actions (never a condition value). None: unreadable."""
    doc = _document(policy)
    if doc is None:
        return None
    found = []
    for st in _statements(doc):
        if st.get("Effect") != "Allow" or st.get("Condition"):
            continue
        principal = st.get("Principal")
        anyone = (
            "NotPrincipal" in st
            or principal == "*"
            or (isinstance(principal, Mapping) and "*" in _as_list(principal.get("AWS")))
        )
        if anyone:
            actions = st.get("NotAction") if "NotAction" in st else st.get("Action")
            found.append(
                {
                    "sid": st.get("Sid"),
                    "principal": "NotPrincipal" if "NotPrincipal" in st else "*",
                    "actions": sorted(str(a) for a in _as_list(actions)),
                    "not_action": "NotAction" in st,
                }
            )
    return found


def _kms(inv: Mapping[str, Any], out: _Collector) -> None:
    keys = inv.get("kms_keys")
    if not isinstance(keys, list):
        out.unknown("AWS-KMS-001", None, "key", "KMS keys not read")
        out.unknown("AWS-KMS-002", None, "key", "KMS keys not read")
        return
    for k in keys:
        arn = k.get("arn") if isinstance(k, Mapping) else None
        if not arn:
            continue
        manager = k.get("manager")
        if manager == "AWS":
            continue  # AWS managed: no rotation check, no policy read
        base = {"key_id": k.get("id"), "region": k.get("region"), "aliases": k.get("aliases")}
        if manager != "CUSTOMER":
            out.unknown("AWS-KMS-001", arn, "key", "key manager not read")
            out.unknown("AWS-KMS-002", arn, "key", "key manager not read")
            continue
        state = k.get("state")
        rotation = _flag(k.get("rotation_enabled"))
        if state is None:
            out.unknown("AWS-KMS-001", arn, "key", "key state not read")
        elif state == "Enabled":
            if rotation is False:
                out.add(
                    "AWS-KMS-001",
                    "low",
                    arn,
                    "key",
                    {**base, "state": state, "rotation_enabled": False},
                )
            elif rotation is None:
                out.unknown("AWS-KMS-001", arn, "key", "key rotation status not read")
        statements = _open_key_statements(k.get("policy"))
        if statements is None:
            out.unknown("AWS-KMS-002", arn, "key", "key policy not read")
        elif statements:
            out.add("AWS-KMS-002", "high", arn, "key", {**base, "statements": statements})


def _trails(inv: Mapping[str, Any], out: _Collector) -> None:
    account_id = inv.get("account_id")
    account_arn = (
        f"arn:{_partition(inv)}:iam::{account_id}:root"
        if isinstance(account_id, str) and _ACCOUNT_ID.match(account_id)
        else None
    )
    trails = inv.get("trails")
    if not isinstance(trails, list):
        out.unknown("AWS-CT-001", account_arn, "account", "trails not read")
        out.unknown("AWS-CT-002", None, "trail", "trails not read")
        return
    unique: dict[str, Mapping[str, Any]] = {}
    for t in trails:
        if isinstance(t, Mapping) and (t.get("arn") or t.get("name")):
            unique.setdefault(str(t.get("arn") or t.get("name")), t)

    covered = _or(
        False,
        *(
            _and(
                _flag(t.get("is_multi_region")),
                _flag(t.get("is_logging")),
                _flag(t.get("has_management_events")),
            )
            for t in unique.values()
        ),
    )
    if covered is False:
        if account_arn is None:
            out.unknown("AWS-CT-001", None, "account", "account id not read")
        else:
            summary = [
                {
                    "name": t.get("name"),
                    "home_region": t.get("home_region"),
                    "is_multi_region": t.get("is_multi_region"),
                    "is_logging": t.get("is_logging"),
                    "has_management_events": t.get("has_management_events"),
                }
                for _, t in sorted(unique.items())
            ]
            out.add("AWS-CT-001", "high", account_arn, "account", {"trails": summary})
    elif covered is None:
        out.unknown("AWS-CT-001", account_arn, "account", "trail settings not read")

    for subject, t in sorted(unique.items()):
        logging_on = _flag(t.get("is_logging"))
        validation = _flag(t.get("log_file_validation"))
        if logging_on is None:
            out.unknown("AWS-CT-002", subject, "trail", "trail status not read")
        elif logging_on and validation is None:
            out.unknown("AWS-CT-002", subject, "trail", "log file validation not read")
        elif logging_on and validation is False:
            details = {
                "name": t.get("name"),
                "home_region": t.get("home_region"),
                "is_logging": True,
                "log_file_validation": False,
            }
            out.add("AWS-CT-002", "low", subject, "trail", details)


# ---------------------------------------------------------------- rules v2: effective access


def _row_dict(row: Any) -> Mapping[str, Any] | None:
    if isinstance(row, Mapping):
        return row
    to_dict = getattr(row, "to_dict", None)
    return to_dict() if callable(to_dict) else None


def _access_rules(inv: Mapping[str, Any], reach: Iterable[Any], out: _Collector) -> set[str]:
    """AWS-ACCESS-001/002 from the engine's rows; returns the buckets AWS-ACCESS-001 fired on."""
    account_pab = _block_settings((inv.get("account") or {}).get("s3_public_access_block"))
    buckets = {
        b.get("arn") or f"arn:aws:s3:::{b.get('name')}": b
        for b in inv.get("buckets") or []
        if isinstance(b, Mapping)
    }
    by_bucket: dict[str, list[Mapping[str, Any]]] = {}
    for raw in reach:
        row = _row_dict(raw)
        if row and isinstance(row.get("bucket_arn"), str) and row.get("can_read") is True:
            by_bucket.setdefault(row["bucket_arn"], []).append(row)

    fired: set[str] = set()
    for bucket_arn in sorted(by_bucket):
        rows = sorted(by_bucket[bucket_arn], key=lambda r: str(r.get("principal_arn")))
        anyone = [
            r
            for r in rows
            if r.get("principal_kind") == "anyone" and r.get("decision") == "allowed"
        ]
        if anyone:
            b = buckets.get(bucket_arn) or {}
            restricted = _or(
                _setting(_block_settings(b.get("public_access_block")), "restrict_public_buckets"),
                _setting(account_pab, "restrict_public_buckets"),
            )
            if restricted is False:
                r = anyone[0]
                details = {
                    "principal": "*",
                    "can_write": r.get("can_write") is True,
                    "via": list(r.get("via") or []),
                    "policy_keys": list(r.get("policy_keys") or []),
                    "limits": dict(r.get("limits") or {}),
                    "confidence": r.get("confidence"),
                }
                out.add("AWS-ACCESS-001", "high", bucket_arn, "bucket", details)
                fired.add(bucket_arn)
            elif restricted is None:
                out.unknown(
                    "AWS-ACCESS-001", bucket_arn, "bucket", "public access block settings not read"
                )

        external = [r for r in rows if r.get("principal_kind") == "external_account"]
        if external:
            accounts = [
                {
                    "principal_arn": r.get("principal_arn"),
                    "account_id": _principal_account(str(r.get("principal_arn") or "")),
                    "can_write": r.get("can_write") is True,
                    "decision": r.get("decision"),
                    "confidence": r.get("confidence"),
                    "via": list(r.get("via") or []),
                }
                for r in external
            ]
            details = {
                "accounts": accounts,
                "conditional": all(r.get("decision") != "allowed" for r in external),
            }
            out.add("AWS-ACCESS-002", "medium", bucket_arn, "bucket", details)
    return fired


def _replace_public_bucket_rules(out: _Collector, buckets: set[str]) -> None:
    """AWS-ACCESS-001 is the stronger proof: drop AWS-S3-001 (and AWS-S3-002, which only
    fires on buckets that are not already public) for the same bucket."""
    if not buckets:
        return
    replaced = ("AWS-S3-001", "AWS-S3-002")
    out.findings = [
        f for f in out.findings if not (f.rule_id in replaced and f.subject_arn in buckets)
    ]
    out.unknowns = [
        u for u in out.unknowns if not (u.rule_id in replaced and u.subject_arn in buckets)
    ]


# ---------------------------------------------------------------- entry points


def evaluate_all(
    inventory: Mapping[str, Any], *, now: datetime, reach: Iterable[Any] | None = None
) -> Evaluation:
    """Findings and the checks that could not be made, both in a stable order.

    reach: the effective access engine's rows (ReachRow objects or their dicts) for this
    inventory. When given, the ACCESS rules run; when None they are skipped.
    """
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    out = _Collector()
    _buckets(inventory, out)
    _users(inventory, now, out)
    _roles(inventory, out)
    _root(inventory, out)
    if _schema_version(inventory) >= 2:
        _rds(inventory, out)
        _kms(inventory, out)
        _trails(inventory, out)
    if reach is not None:
        _replace_public_bucket_rules(out, _access_rules(inventory, reach, out))
    findings = sorted(
        out.findings,
        key=lambda f: (SEVERITY_RANK[f.severity], f.rule_id, f.subject_arn, f.dedup_subject),
    )
    unknowns = sorted(
        set(out.unknowns),
        key=lambda u: (u.rule_id, u.subject_arn or "", u.key_last4 or "", u.reason),
    )
    return Evaluation(findings=findings, unknowns=unknowns)


def evaluate(
    inventory: dict, *, now: datetime, reach: Iterable[Any] | None = None
) -> list[CloudFinding]:
    """Every finding the AWS rules produce for one inventory (schema_version 1 or 2).

    Same input, same list in the same order: high first, then by rule id and subject.
    """
    return evaluate_all(inventory, now=now, reach=reach).findings
