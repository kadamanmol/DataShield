"""The IAM policy evaluator (app.cloud.access.policy): matching edge cases. Pure."""

import pytest

from app.cloud.access.policy import (
    Level,
    Principal,
    Target,
    action_matches,
    evaluate_document,
    glob_can_extend,
    glob_covers_all,
    glob_match,
    principal_match,
    resource_covers,
    resource_reaches,
)

A = "111122223333"
B = "444455556666"
USER = Principal(f"arn:aws:iam::{A}:user/alice", "user", A)
ROLE = Principal(f"arn:aws:iam::{A}:role/app/reader", "role", A)
EXT = Principal(f"arn:aws:iam::{B}:root", "external_account", B)
ANYONE = Principal("*", "anyone")
SVC = Principal("logging.s3.amazonaws.com", "aws_service", service="logging.s3.amazonaws.com")
FED = Principal("cognito-identity.amazonaws.com", "external_unknown")
CANON = Principal("abc123canonical", "external_unknown")
OBJ = Target.bucket_objects("arn:aws:s3:::data")


def doc(*sts):
    return {"Version": "2012-10-17", "Statement": list(sts)}


# ---------------------------------------------------------------- wildcards


@pytest.mark.parametrize(
    ("pattern", "value", "ci", "ok"),
    [
        ("s3:Get*", "s3:GetObject", True, True),
        ("S3:GETOBJECT", "s3:GetObject", True, True),
        ("s3:Get?bject", "s3:GetObject", True, True),
        ("s3:Get?", "s3:GetObject", True, False),
        ("*", "kms:Decrypt", True, True),
        ("arn:aws:s3:::Data", "arn:aws:s3:::data", False, False),
        ("arn:aws:s3:::d?ta", "arn:aws:s3:::data", False, True),
        ("arn:aws:s3:::da.a", "arn:aws:s3:::data", False, False),  # regex chars are literal
    ],
)
def test_glob_match(pattern, value, ci, ok):
    assert glob_match(pattern, value, ignore_case=ci) is ok


def test_glob_prefix_helpers():
    prefix = "arn:aws:s3:::data/"
    assert glob_can_extend("arn:aws:s3:::data/public/*", prefix)
    assert not glob_covers_all("arn:aws:s3:::data/public/*", prefix)
    assert glob_covers_all("arn:aws:s3:::data/*", prefix)
    assert glob_covers_all("arn:aws:s3:::d*", prefix)
    assert glob_covers_all("*", prefix)
    assert not glob_can_extend("arn:aws:s3:::other/*", prefix)
    assert not glob_can_extend("arn:aws:s3:::data", prefix)


# ---------------------------------------------------------------- actions and resources


def test_action_and_not_action():
    assert action_matches({"Action": ["s3:List*", "s3:get*"]}, "s3:GetObject")
    assert not action_matches({"Action": "s3:PutObject"}, "s3:GetObject")
    assert action_matches({"NotAction": "iam:*"}, "s3:GetObject")
    assert not action_matches({"NotAction": ["s3:*"]}, "s3:GetObject")
    assert not action_matches({}, "s3:GetObject")


def test_resource_reaches_and_covers_objects():
    prefix_only = {"Resource": "arn:aws:s3:::data/public/*"}
    assert resource_reaches(prefix_only, OBJ)
    assert not resource_covers(prefix_only, OBJ)
    whole = {"Resource": ["arn:aws:s3:::data/*"]}
    assert resource_reaches(whole, OBJ) and resource_covers(whole, OBJ)
    # The bucket ARN itself is not an object.
    assert not resource_reaches({"Resource": "arn:aws:s3:::data"}, OBJ)
    # NotResource: allow reaches unless every object is excluded.
    assert resource_reaches({"NotResource": "arn:aws:s3:::data/secret/*"}, OBJ)
    assert not resource_reaches({"NotResource": "arn:aws:s3:::data/*"}, OBJ)
    # Deny with NotResource covers the bucket only when nothing of it is excluded.
    assert resource_covers({"NotResource": "arn:aws:s3:::other/*"}, OBJ)
    assert not resource_covers({"NotResource": "arn:aws:s3:::data/secret/*"}, OBJ)
    # No Resource at all (trust policies): applies.
    assert resource_reaches({}, Target("arn:aws:iam::1:role/x"))


def test_plain_arn_target():
    t = Target(f"arn:aws:iam::{A}:role/app/reader")
    assert resource_reaches({"Resource": f"arn:aws:iam::{A}:role/*"}, t)
    assert not resource_reaches({"Resource": f"arn:aws:iam::{B}:role/*"}, t)


# ---------------------------------------------------------------- principals


@pytest.mark.parametrize(
    ("principal", "who", "expected"),
    [
        ("*", USER, "direct"),
        ({"AWS": "*"}, ANYONE, "direct"),
        ({"AWS": "*"}, SVC, "direct"),
        ({"AWS": A}, USER, "account"),
        ({"AWS": f"arn:aws:iam::{A}:root"}, ROLE, "account"),
        ({"AWS": [f"arn:aws:iam::{A}:user/alice"]}, USER, "direct"),
        ({"AWS": f"arn:aws:iam::{A}:user/bob"}, USER, None),
        ({"AWS": f"arn:aws:sts::{A}:assumed-role/reader/s1"}, ROLE, "direct"),
        ({"AWS": f"arn:aws:iam::{A}:root"}, ANYONE, None),
        # The whole external account is trusted directly by its root / bare account id.
        ({"AWS": f"arn:aws:iam::{B}:root"}, EXT, "direct"),
        ({"AWS": B}, EXT, "direct"),
        # A specific member of the external account is only an account-granularity match:
        # the engine surfaces it conservatively (a conditional external row).
        ({"AWS": f"arn:aws:iam::{B}:role/x"}, EXT, "account"),
        ({"AWS": f"arn:aws:iam::{B}:root"}, USER, None),
        ({"Service": "logging.s3.amazonaws.com"}, SVC, "direct"),
        ({"Service": "logging.s3.amazonaws.com"}, USER, None),
        # Federated/CanonicalUser grants match only an external_unknown carrying their value.
        ({"Federated": "cognito-identity.amazonaws.com"}, FED, "direct"),
        ({"Federated": "cognito-identity.amazonaws.com"}, USER, None),
        ({"Federated": "cognito-identity.amazonaws.com"}, CANON, None),
        ({"CanonicalUser": "abc123canonical"}, CANON, "direct"),
        ({"CanonicalUser": "abc"}, ANYONE, None),
        ({"CanonicalUser": "abc"}, FED, None),
    ],
)
def test_principal_match(principal, who, expected):
    assert principal_match({"Principal": principal}, who) == expected


def test_not_principal_and_no_principal():
    st = {"NotPrincipal": {"AWS": f"arn:aws:iam::{A}:user/alice"}}
    assert principal_match(st, USER) is None
    assert principal_match(st, ROLE) == "direct"
    assert principal_match(st, ANYONE) == "direct"
    # An account in NotPrincipal excludes every principal of that account.
    assert principal_match({"NotPrincipal": {"AWS": A}}, ROLE) is None
    # A resource-policy statement without Principal names nobody...
    assert principal_match({}, USER) is None
    # ...but identity policies (no principal given) always apply.
    assert principal_match({}, None) == "direct"


# ---------------------------------------------------------------- documents


def test_document_levels():
    d = doc(
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
        {
            "Effect": "Allow",
            "Action": "s3:PutObject",
            "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": "true"}},
        },
    )
    assert evaluate_document(d, "s3:GetObject", OBJ).allow == Level.ALLOW
    assert evaluate_document(d, "s3:PutObject", OBJ).allow == Level.COND
    assert evaluate_document(d, "s3:DeleteObject", OBJ).allow == Level.NONE


def test_document_denies():
    cond = {"StringNotEquals": {"aws:SourceVpc": "vpc-1"}}
    d = doc(
        {"Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::data/secret/*"},
        {"Effect": "Deny", "Action": "s3:PutObject", "Resource": "*", "Condition": cond},
        {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "arn:aws:s3:::data/*"},
    )
    # A Deny on one prefix does not take away the whole bucket.
    assert evaluate_document(d, "s3:GetObject", OBJ).deny == Level.NONE
    assert evaluate_document(d, "s3:PutObject", OBJ).deny == Level.COND
    assert evaluate_document(d, "s3:DeleteObject", OBJ).deny == Level.ALLOW


def test_document_principals_split_direct_and_account():
    d = doc(
        {"Effect": "Allow", "Principal": {"AWS": A}, "Action": "kms:Decrypt", "Resource": "*"},
        {"Effect": "Allow", "Principal": {"AWS": USER.arn}, "Action": "kms:*", "Resource": "*"},
    )
    t = Target("arn:aws:kms:ap-south-1:111122223333:key/k")
    u = evaluate_document(d, "kms:Decrypt", t, USER)
    assert (u.allow, u.account_allow) == (Level.ALLOW, Level.ALLOW)
    r = evaluate_document(d, "kms:Decrypt", t, ROLE)
    assert (r.allow, r.account_allow) == (Level.NONE, Level.ALLOW)
    assert evaluate_document(d, "kms:Decrypt", t, ANYONE).allow == Level.NONE


def test_unreadable_documents_grant_nothing():
    for bad in (None, "not json", 7, {"Statement": "nope"}):
        assert evaluate_document(bad, "s3:GetObject", OBJ) == evaluate_document(
            {}, "s3:GetObject", OBJ
        )
    assert (
        evaluate_document(
            '{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}',
            "s3:GetObject",
            OBJ,
        ).allow
        == Level.ALLOW
    )
