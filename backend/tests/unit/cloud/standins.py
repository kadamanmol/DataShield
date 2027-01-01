"""Stand-ins for the wave 2 parts built on other branches, so the backend's v2 path is tested
on its own: reach rows shaped like app.cloud.access's ReachRow (with to_dict(), the
contract's JSON) and an evaluation shaped like app.rules.cloud_aws.Evaluation from rules v2.

Tests install them with monkeypatch on app.cloud.ingest._effective_reach / _evaluate_v2, so
they do not depend on what the engine or the rules decide; one DB test runs the real ones.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tests.unit.cloud.frozen import (
    ACCOUNT_ID,
    OPEN_CONFIG,
    OPEN_KEY,
    PARTNER_ACCOUNT,
    PRIVATE_RECORDS,
    PUBLIC_DB,
    PUBLIC_SITE,
    TRAIL,
)

ANALYST = f"arn:aws:iam::{ACCOUNT_ID}:user/ds-synth-analyst"
ADMIN = f"arn:aws:iam::{ACCOUNT_ID}:user/ds-synth-admin"
PIPELINE = f"arn:aws:iam::{ACCOUNT_ID}:role/ds-synth-data-pipeline"
PARTNER_ROOT = f"arn:aws:iam::{PARTNER_ACCOUNT}:root"
GHOST = f"arn:aws:iam::{ACCOUNT_ID}:user/not-in-the-inventory"
LOG_SERVICE = "logging.s3.amazonaws.com"
ACCESS_LOGS = "arn:aws:s3:::ds-synth-access-logs"
ROOT = f"arn:aws:iam::{ACCOUNT_ID}:root"

CHECKED = {"boundary": "none", "scp": "not_available", "kms": "not_needed"}


@dataclass(frozen=True)
class FakeReachRow:
    principal_arn: str
    principal_kind: str
    bucket_arn: str
    can_read: bool
    can_write: bool
    decision: str
    via: list[str]
    policy_keys: list[str]
    limits: dict[str, str]
    confidence: str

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
            "limits": dict(self.limits),
            "confidence": self.confidence,
        }


def row(
    principal,
    kind,
    bucket,
    *,
    read=True,
    write=False,
    decision="allowed",
    via=None,
    keys=(),
    limits=None,
    confidence="effective",
) -> FakeReachRow:
    return FakeReachRow(
        principal,
        kind,
        bucket,
        read,
        write,
        decision,
        list(via or ["identity_policy"]),
        list(keys),
        dict(limits or CHECKED),
        confidence,
    )


def reach_rows() -> list[FakeReachRow]:
    """9 rows -> 6 edges: two paths merge, a ghost user and a no-access row are skipped."""
    return [
        row(ANALYST, "user", OPEN_CONFIG, keys=["user/ds-synth-analyst/read"]),
        # A second path for the same pair, conditional: merges into the one above.
        row(
            ANALYST,
            "user",
            OPEN_CONFIG,
            write=True,
            decision="conditional",
            via=["identity_policy", f"assumed_role:{PIPELINE}"],
            keys=["role/ds-synth-data-pipeline/s3-all"],
            confidence="inferred",
        ),
        row(
            PIPELINE,
            "role",
            PRIVATE_RECORDS,
            write=True,
            keys=["role/ds-synth-data-pipeline/s3-all"],
        ),
        row("*", "anyone", PUBLIC_SITE, via=["bucket_policy"]),
        row(
            PARTNER_ROOT,
            "external_account",
            PRIVATE_RECORDS,
            decision="conditional",
            via=["bucket_policy"],
            limits={"boundary": "none", "scp": "not_available", "kms": "unknown"},
            confidence="inferred",
        ),
        row(LOG_SERVICE, "aws_service", ACCESS_LOGS, read=False, write=True, via=["bucket_policy"]),
        row(
            ADMIN,
            "user",
            PUBLIC_SITE,
            write=True,
            keys=["arn:aws:iam::aws:policy/AdministratorAccess"],
        ),
        row(GHOST, "user", PUBLIC_SITE),  # not in the inventory: skipped
        row(ADMIN, "user", OPEN_CONFIG, read=False, write=False),  # no access: skipped
    ]


@dataclass(frozen=True)
class FakeFinding:
    rule_id: str
    rule_version: str
    severity: str
    title: str
    subject_arn: str
    subject_kind: str
    key_last4: str | None
    details: dict[str, Any]
    fix: str
    dedup_subject: str


@dataclass(frozen=True)
class FakeUnknown:
    rule_id: str
    subject_arn: str | None
    subject_kind: str
    key_last4: str | None
    reason: str


@dataclass
class FakeEvaluation:
    findings: list[FakeFinding] = field(default_factory=list)
    unknowns: list[FakeUnknown] = field(default_factory=list)


def finding(rule_id, severity, subject, kind) -> FakeFinding:
    return FakeFinding(
        rule_id=rule_id,
        rule_version="2",
        severity=severity,
        title=f"{rule_id} title",
        subject_arn=subject,
        subject_kind=kind,
        key_last4=None,
        details={"evidence": rule_id},
        fix=f"{rule_id} fix",
        dedup_subject=f"{rule_id}\x00{subject}",
    )


FINDINGS = (
    ("AWS-ACCESS-001", "high", PUBLIC_SITE, "bucket"),
    ("AWS-ACCESS-002", "medium", PRIVATE_RECORDS, "bucket"),
    ("AWS-RDS-001", "high", PUBLIC_DB, "database"),
    ("AWS-KMS-002", "high", OPEN_KEY, "key"),
    ("AWS-CT-002", "low", TRAIL, "trail"),
    ("AWS-CT-001", "high", ROOT, "account"),
    ("AWS-IAM-001", "high", ADMIN, "user"),
)


class FakeRules:
    """evaluate_all(inventory, now=, reach=) stand-in: FINDINGS minus `drop`, and records the
    reach it was given."""

    def __init__(self) -> None:
        self.calls: list[Any] = []
        self.drop: set[str] = set()
        self.unknowns: list[FakeUnknown] = []

    def __call__(self, inventory, now, reach) -> FakeEvaluation:
        self.calls.append(reach)
        return FakeEvaluation(
            [finding(*f) for f in FINDINGS if f[0] not in self.drop], list(self.unknowns)
        )
