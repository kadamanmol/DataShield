"""Shared pieces of the AWS scanner: the botocore config, timestamps, error handling and
the call recorder that turns every AWS answer into coverage and the `partial` flag.

Never log or keep secret values, session tokens or full access key IDs. Errors are reduced
to (operation, code) before they are stored anywhere.
"""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Callable, Container
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.cloud.aws.permissions import ACTION_FOR_OPERATION, LATEST_POLICY_VERSION, permissions

SCHEMA_VERSION = 2  # the inventory scan() produces by default
SCANNER_VERSIONS = {1: "aws-scanner/1.0.0", 2: "aws-scanner/2.0.0"}  # per schema_version
SCANNER_VERSION = SCANNER_VERSIONS[SCHEMA_VERSION]

# Standard retry mode: exponential backoff with jitter on throttling and transient errors.
# The timeouts and retry count are deliberately bounded so one black-holed call cannot
# dominate a scan: worst case is roughly (connect_timeout + read_timeout) * max_attempts
# plus standard backoff, i.e. well under ~90s, which the worker's per-scan budget tolerates.
# (Before: max_attempts=8/read_timeout=30 gave ~320s for a single stuck call.)
BOTO_CONFIG = Config(
    retries={"max_attempts": 3, "mode": "standard"},
    connect_timeout=5,
    read_timeout=20,
    user_agent_extra="datashield-aws-scanner/2.0.0",
)

# Verify runs synchronously behind a short API timeout (config.aws_verify_timeout_seconds,
# 30s), so its calls are bounded far tighter than a scan's: a single stuck verify call must
# finish well inside that budget, or the worker thread that runs it leaks for minutes.
# Worst case here is ~(3 + 5) * 2 ≈ 16s, comfortably under the 30s verify budget.
VERIFY_BOTO_CONFIG = Config(
    retries={"max_attempts": 2, "mode": "standard"},
    connect_timeout=3,
    read_timeout=5,
    user_agent_extra="datashield-aws-scanner/2.0.0",
)

# Answers that mean "nothing is configured", not "the scan failed".
ABSENT_CODES = frozenset(
    {
        "NoSuchPublicAccessBlockConfiguration",
        "NoSuchBucketPolicy",
        "ServerSideEncryptionConfigurationNotFoundError",
        "NoSuchTagSet",
        "NoSuchEntity",
    }
)
DENIED_CODES = frozenset(
    {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AllAccessDisabled"}
)
# AWS Organizations answers these to any account that is not the management account or a
# delegated administrator, and when the account is in no organization: the usual case, so
# they mean "not available here", never a failed scan (the call is counted as not tested).
# This set gates the first call (DescribeOrganization): until it answers we cannot tell
# whether the account can read its organization at all.
ORG_UNAVAILABLE_CODES = frozenset(
    {"AWSOrganizationsNotInUseException", "AccessDeniedException", "AccessDenied"}
)
# Once DescribeOrganization has answered, the account IS in an organization and may read it,
# so only "not in use" still counts as unavailable. An AccessDenied on a deeper org call
# (ListParents, ListPolicies, ListTargetsForPolicy) is then a real permission gap: it must
# make the scan partial so the effective-access engine treats SCPs as unknown rather than
# silently assuming there are none (which would over-report access).
ORG_DEEP_UNAVAILABLE_CODES = frozenset({"AWSOrganizationsNotInUseException"})


def iso(value: datetime | str | None) -> str | None:
    """UTC ISO 8601 with a Z and whole seconds, or None."""
    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def now_iso() -> str:
    return iso(datetime.now(UTC)) or ""


def error_code(exc: BaseException) -> str:
    """The AWS error code only: no message, request ID or ARN (messages can name other
    accounts' resources)."""
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code") or "ClientError")
    if isinstance(exc, BotoCoreError):
        return type(exc).__name__
    return "InternalError"


def policy_document(raw: Any) -> dict | None:
    """IAM returns policy documents URL-encoded; boto3 usually decodes them already."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        return raw
    text = urllib.parse.unquote(str(raw))
    doc = json.loads(text)
    return doc if isinstance(doc, dict) else None


@dataclass
class Recorder:
    """Keeps, per AWS operation ("service:Operation"), how many calls were answered and how many were refused,
    plus the sanitised errors the scan could not work around. `version` is the permission
    set the coverage report lists (policy version; 2 by default)."""

    version: int = LATEST_POLICY_VERSION
    ok: dict[str, int] = field(default_factory=dict)
    denied: dict[str, int] = field(default_factory=dict)
    failed: dict[str, int] = field(default_factory=dict)
    errors: list[dict[str, str]] = field(default_factory=list)

    def answered(self, operation: str) -> None:
        self.ok[operation] = self.ok.get(operation, 0) + 1

    def refused(self, operation: str, code: str, resource: str | None = None) -> dict:
        """`operation` is "service:Operation" (e.g. "s3:GetBucketTagging"). Returns the short
        error for the resource it belongs to: {"operation": "GetBucketTagging", "code": ...}."""
        bucket = self.denied if code in DENIED_CODES else self.failed
        bucket[operation] = bucket.get(operation, 0) + 1
        service, _, name = operation.partition(":")
        err = {"service": service, "operation": name, "code": code}
        if resource:
            err["resource"] = resource
        self.errors.append(err)
        return {"operation": name, "code": code}

    @property
    def partial(self) -> bool:
        return bool(self.errors)

    def coverage(self) -> list[dict[str, str]]:
        """One row per permission of the policy version: ok, denied, partial (some calls
        refused), error (failed for another reason) or not_tested (no call needed it, or AWS
        said the data is not available to this account)."""
        by_action: dict[str, dict[str, int]] = {}
        for source, key in ((self.ok, "ok"), (self.denied, "denied"), (self.failed, "error")):
            for operation, n in source.items():
                action = ACTION_FOR_OPERATION.get(operation)
                if action:
                    by_action.setdefault(action, {}).setdefault(key, 0)
                    by_action[action][key] += n
        rows = []
        for perm in permissions(self.version):
            counts = by_action.get(perm.action, {})
            rows.append(
                {
                    "permission": perm.action,
                    "status": coverage_status(counts),
                    "feature": perm.feature,
                }
            )
        return rows


def coverage_status(counts: dict[str, int]) -> str:
    ok, denied, failed = counts.get("ok", 0), counts.get("denied", 0), counts.get("error", 0)
    if not (ok or denied or failed):
        return "not_tested"
    if ok and (denied or failed):
        return "partial"
    if ok:
        return "ok"
    return "denied" if denied else "error"


def call(
    rec: Recorder,
    operation: str,
    fn: Callable[..., Any],
    *,
    absent: frozenset[str] | set[str] = frozenset(),
    unavailable: Container[str] = frozenset(),
    resource: str | None = None,
    **kwargs: Any,
) -> tuple[Any, str | None, dict | None]:
    """Run one AWS call. Returns (response, absent_code, error):
    - (response, None, None) when AWS answered;
    - (None, code, None) when AWS answered with an expected "nothing configured" code
      (`absent`, counted as answered) or a "not available to this account" code
      (`unavailable`, counted nowhere, so its permission stays not_tested);
    - (None, None, {"operation", "code"}) when the call was refused or failed.
    """
    try:
        response = fn(**kwargs)
    except ClientError as exc:
        code = error_code(exc)
        if code in absent:
            rec.answered(operation)
            return None, code, None
        if code in unavailable:
            return None, code, None
        return None, None, rec.refused(operation, code, resource)
    except BotoCoreError as exc:
        return None, None, rec.refused(operation, error_code(exc), resource)
    rec.answered(operation)
    return response, None, None


def paginate(
    rec: Recorder,
    client: Any,
    method: str,
    operation: str,
    result_key: str,
    *,
    resource: str | None = None,
    page_size: int | None = None,
    unavailable: Container[str] = frozenset(),
    **kwargs: Any,
) -> tuple[list[Any], dict | None]:
    """All items of a paginated list call. On an error midway, returns the items read so
    far and the error (the caller marks its result incomplete). A code in `unavailable`
    is not recorded and comes back as {"operation", "code", "unavailable": True}."""
    items: list[Any] = []
    config = {"PageSize": page_size} if page_size else {}
    try:
        if client.can_paginate(method):
            pages = client.get_paginator(method).paginate(PaginationConfig=config, **kwargs)
            for page in pages:
                rec.answered(operation)
                items.extend(page.get(result_key, []))
        else:
            page = getattr(client, method)(**kwargs)
            rec.answered(operation)
            items.extend(page.get(result_key, []))
    except (ClientError, BotoCoreError) as exc:
        code = error_code(exc)
        if code in unavailable:
            return items, {
                "operation": operation.partition(":")[2],
                "code": code,
                "unavailable": True,
            }
        return items, rec.refused(operation, code, resource)
    return items, None
