"""Connecting to a customer's AWS account: the injectable session factory and the verify step.

No database here. The API (verify) and the worker (scan) both get an AWS session through a
SessionFactory, so tests can hand in a moto session or a fake instead of calling STS.
"""

import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from typing import Any

import boto3

from app.cloud.aws import AccountMismatchError, AwsAccessError, assume, verify
from app.cloud.aws.common import VERIFY_BOTO_CONFIG
from app.cloud.mapping import error_text

log = logging.getLogger("datashield.cloud")

# (role_arn, external_id) -> a boto3 Session holding the assumed role's credentials.
SessionFactory = Callable[[str, str], boto3.Session]


def default_session_factory(role_arn: str, external_id: str) -> boto3.Session:
    """STS AssumeRole with DataShield's own credentials (the standard AWS credential chain)."""
    return assume(role_arn, external_id)


@dataclass
class VerifyOutcome:
    status: str  # "verified" | "failed"
    error: str | None  # sanitised: "<Operation>: <Code>", "account_mismatch", "timeout", ...
    coverage: list[dict[str, Any]] | None = None
    missing_permissions: list[str] = field(default_factory=list)


def _verify(factory: SessionFactory, role_arn: str, external_id: str, account_id: str):
    session = factory(role_arn, external_id)
    # Bound every probe call tightly and skip the credential-report wait: a single stuck
    # call then finishes near the verify budget instead of leaving this worker thread
    # retrying for minutes after verify_account's timeout has already returned.
    return verify(session, account_id, config=VERIFY_BOTO_CONFIG, poll_credential_report=False)


def verify_account(
    factory: SessionFactory,
    role_arn: str,
    external_id: str,
    account_id: str,
    *,
    timeout: float,
) -> VerifyOutcome:
    """Assume the role and check the account and permissions, within `timeout` seconds.

    Verified means the role could be assumed and belongs to the account; permissions the role
    lacks show in the coverage (the page lists them) but do not fail the verify. Never raises.
    """
    pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aws-verify")
    try:
        result = pool.submit(_verify, factory, role_arn, external_id, account_id).result(
            timeout=timeout
        )
    except FutureTimeout:
        return VerifyOutcome("failed", "timeout")
    except AwsAccessError as exc:
        return VerifyOutcome("failed", error_text(exc.operation, exc.code))
    except ValueError:
        return VerifyOutcome("failed", "invalid_role_arn")
    except Exception as exc:  # never let an AWS library surprise become a 500
        log.warning("aws verify failed unexpectedly: %s", type(exc).__name__)
        return VerifyOutcome("failed", "internal_error")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    if not result.account_matches:
        # Never store or show the other account's id: only that it did not match.
        error = "account_mismatch" if result.error == "account_mismatch" else None
        if error is None:
            op, _, code = (result.error or "").partition(": ")
            error = error_text(op, code) if code else "connection_failed"
        return VerifyOutcome("failed", error)
    return VerifyOutcome(
        "verified",
        None,
        coverage=list(result.coverage),
        missing_permissions=list(result.missing_permissions),
    )


def scan_error(exc: BaseException) -> str:
    """The sanitised text stored on a failed scan job: an AWS operation and code, or a short
    word. Never the exception's message (it can hold request ids or other accounts' ARNs)."""
    if isinstance(exc, AwsAccessError):
        return error_text(exc.operation, exc.code)
    if isinstance(exc, AccountMismatchError):
        return "account_mismatch"
    if isinstance(exc, ValueError):
        return "invalid_role_arn"
    return "internal_error"
