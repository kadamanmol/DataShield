"""assume() and verify() against moto (moto does not enforce trust policies or external
IDs, so these cover the calls and the account check, not AWS's authorisation)."""

import pytest
from moto import mock_aws

from app.cloud.aws import AccountMismatchError, AwsAccessError, assume, scan, verify
from app.cloud.aws.permissions import PERMISSIONS
from tests.unit.cloud.synthetic import load_build_account, record_calls

EXTERNAL_ID = "ds-0123456789abcdef0123456789abcdef"
CUSTOMER = "111122223333"


@pytest.fixture
def base():
    with mock_aws():
        yield load_build_account().session()


def test_assume_returns_a_session_in_the_role_account(base):
    calls = record_calls(base)
    session = assume(
        f"arn:aws:iam::{CUSTOMER}:role/DataShieldReadOnly", EXTERNAL_ID, base_session=base
    )
    assert session.client("sts").get_caller_identity()["Account"] == CUSTOMER
    assert calls == ["sts:AssumeRole"]
    creds = session.get_credentials()
    assert creds.token  # short-lived session credentials


def test_assume_sends_the_external_id(base):
    sent = []
    base.events.register(
        "before-parameter-build.sts.AssumeRole", lambda params, **_: sent.append(dict(params))
    )
    assume(f"arn:aws:iam::{CUSTOMER}:role/DataShieldReadOnly", EXTERNAL_ID, base_session=base)
    assert sent[0]["ExternalId"] == EXTERNAL_ID
    assert sent[0]["RoleSessionName"] == "datashield-scanner"
    assert sent[0]["DurationSeconds"] == 3600


@pytest.mark.parametrize(
    ("role_arn", "external_id"),
    [
        ("arn:aws:iam::1234:role/x", EXTERNAL_ID),
        (f"arn:aws:iam::{CUSTOMER}:user/x", EXTERNAL_ID),
        (f"arn:aws:iam::{CUSTOMER}:role/x", ""),
    ],
)
def test_assume_rejects_bad_input(base, role_arn, external_id):
    with pytest.raises(ValueError):
        assume(role_arn, external_id, base_session=base)


def test_assume_failure_is_sanitised(base):
    load_build_account().deny_operation(base, "sts", "AssumeRole")
    with pytest.raises(AwsAccessError) as err:
        assume(f"arn:aws:iam::{CUSTOMER}:role/DataShieldReadOnly", EXTERNAL_ID, base_session=base)
    assert err.value.operation == "AssumeRole"
    assert err.value.code == "AccessDenied"
    assert CUSTOMER not in str(err.value)


def test_verify_account_mismatch(base):
    session = assume(
        f"arn:aws:iam::{CUSTOMER}:role/DataShieldReadOnly", EXTERNAL_ID, base_session=base
    )
    calls = record_calls(session)
    result = verify(session, "444455556666")
    assert result.ok is False
    assert result.account_matches is False
    assert result.account_id == CUSTOMER
    assert result.error == "account_mismatch"
    assert result.coverage == []
    assert calls == ["sts:GetCallerIdentity"]  # nothing else is probed in the wrong account
    with pytest.raises(AccountMismatchError):
        scan(session, "444455556666")


def test_verify_on_the_synthetic_account():
    build = load_build_account()
    with build.synthetic_account() as session:
        result = verify(session, build.ACCOUNT_ID)
    assert result.ok is True, result.missing_permissions
    assert result.account_matches is True and result.error is None
    statuses = {c["permission"]: c["status"] for c in result.coverage}
    assert set(statuses) == {p.action for p in PERMISSIONS}
    assert statuses["s3:GetBucketTagging"] == "ok"
    assert statuses["iam:GetRolePolicy"] == "ok"
    assert statuses["iam:GenerateCredentialReport"] == "ok"
    # needs a real key ID: checked by a scan, not by verify
    assert statuses["iam:GetAccessKeyLastUsed"] == "not_tested"
    assert result.to_dict()["coverage"] == result.coverage


def test_verify_reports_missing_permissions():
    build = load_build_account()
    with build.synthetic_account() as session:
        build.deny_operation(session, "s3", "GetBucketLogging")
        build.deny_operation(session, "iam", "ListRoles")
        result = verify(session, build.ACCOUNT_ID)
    assert result.ok is False
    assert result.error is None
    assert result.missing_permissions == ["s3:GetBucketLogging", "iam:ListRoles"]
    feature = {c["permission"]: c["feature"] for c in result.coverage}
    assert feature["s3:GetBucketLogging"] == "Bucket access logging"


def test_verify_in_an_empty_account(base):
    result = verify(base, "123456789012")
    assert result.ok is True
    statuses = {c["permission"]: c["status"] for c in result.coverage}
    assert statuses["s3:ListAllMyBuckets"] == "ok"
    assert statuses["s3:GetBucketTagging"] == "not_tested"  # no bucket to read it on
    assert statuses["iam:GetRole"] == "ok"  # probe name answered NoSuchEntity: allowed
