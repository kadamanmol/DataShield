"""bucket_reach: wildcards, deny, conditions, groups, NotAction/NotResource."""

import pytest

from app.cloud.aws.reach import (
    Reach,
    bucket_reach,
    glob_can_extend,
    glob_covers_all,
    glob_match,
)

A = "123456789012"
BUCKETS = ["alpha", "beta", "beta-logs", "gamma"]


def allow(action, resource, **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action, resource, **extra):
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def inventory_for(*statements, groups=None, group_statements=None, kind="role"):
    """One identity (role by default) with one inline policy holding `statements`."""
    inv = {
        "buckets": [{"name": b, "arn": f"arn:aws:s3:::{b}"} for b in BUCKETS],
        "users": [],
        "groups": [],
        "roles": [],
        "policies": {},
    }
    key = f"{kind}/x/p"
    inv["policies"][key] = {
        "name": "p",
        "aws_managed": False,
        "document": {"Version": "2012-10-17", "Statement": list(statements)},
    }
    ident = {
        "name": "x",
        "arn": f"arn:aws:iam::{A}:{kind}/x",
        "attached_policy_arns": [],
        "inline_policy_keys": [key],
    }
    if kind == "user":
        ident["groups"] = groups or []
        inv["users"].append(ident)
    else:
        inv["roles"].append(ident)
    for g in groups or []:
        gkey = f"group/{g}/gp"
        inv["groups"].append(
            {"name": g, "arn": f"arn:aws:iam::{A}:group/{g}", "attached_policy_arns": [],
             "inline_policy_keys": [gkey]}
        )  # fmt: skip
        inv["policies"][gkey] = {
            "name": "gp",
            "aws_managed": False,
            "document": {"Version": "2012-10-17", "Statement": list(group_statements or [])},
        }
    return inv


def table(inv):
    return {
        r.bucket_arn.rsplit(":", 1)[-1]: (r.can_read, r.can_write, r.conditional)
        for r in bucket_reach(inv)
    }


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        ("s3:*", (True, True)),
        ("*", (True, True)),
        ("s3:Get*", (True, False)),
        ("s3:GetObject", (True, False)),
        ("S3:getobject", (True, False)),  # actions are case-insensitive
        ("s3:ListBucket", (True, False)),
        ("s3:Put*", (False, True)),
        ("s3:PutObject", (False, True)),
        ("s3:DeleteObject", (False, True)),
        ("s3:Get?bject", (True, False)),
        ("s3:GetBucketPolicy", None),  # configuration read is not data access
        ("s3:List*", (True, False)),
        ("ec2:*", None),
        (["s3:GetObject", "s3:PutObject"], (True, True)),
    ],
)
def test_action_wildcards(action, expected):
    resources = ["arn:aws:s3:::*"]
    got = table(inventory_for(allow(action, resources)))
    if expected is None:
        assert got == {}
    else:
        assert got == {b: (*expected, False) for b in BUCKETS}


@pytest.mark.parametrize(
    ("resource", "buckets"),
    [
        ("*", BUCKETS),
        ("arn:aws:s3:::*", BUCKETS),
        ("arn:aws:s3:::beta/*", ["beta"]),  # objects only: GetObject reaches, ListBucket not
        ("arn:aws:s3:::beta*", ["beta", "beta-logs"]),
        ("arn:aws:s3:::beta/reports/*", ["beta"]),  # some objects still count as reach
        ("arn:aws:s3:::?lpha/*", ["alpha"]),
        ("arn:aws:s3:::beta", []),  # bucket ARN only: no object is readable with GetObject
        ("arn:aws:s3:::BETA/*", []),  # resources are case-sensitive
        (["arn:aws:s3:::alpha/*", "arn:aws:s3:::gamma/*"], ["alpha", "gamma"]),
    ],
)
def test_resource_wildcards(resource, buckets):
    got = table(inventory_for(allow("s3:GetObject", resource)))
    assert sorted(got) == sorted(buckets)


def test_list_bucket_needs_the_bucket_arn():
    got = table(inventory_for(allow("s3:ListBucket", "arn:aws:s3:::beta")))
    assert got == {"beta": (True, False, False)}
    assert table(inventory_for(allow("s3:ListBucket", "arn:aws:s3:::beta/*"))) == {}


def test_unconditional_deny_removes_the_allow():
    inv = inventory_for(
        allow("s3:*", "*"),
        deny("s3:*", ["arn:aws:s3:::beta", "arn:aws:s3:::beta/*"]),
    )
    got = table(inv)
    assert "beta" not in got
    assert got["alpha"] == (True, True, False)


def test_deny_of_write_only_keeps_read():
    inv = inventory_for(allow("s3:*", "*"), deny(["s3:Put*", "s3:DeleteObject"], "*"))
    assert table(inv) == {b: (True, False, False) for b in BUCKETS}


def test_deny_covering_part_of_a_bucket_keeps_the_allow():
    inv = inventory_for(
        allow("s3:GetObject", "*"), deny("s3:GetObject", "arn:aws:s3:::beta/secret/*")
    )
    assert table(inv)["beta"] == (True, False, False)


def test_deny_wildcard_bucket_pattern_covers():
    inv = inventory_for(allow("s3:GetObject", "*"), deny("s3:*", "arn:aws:s3:::beta*"))
    got = table(inv)
    assert "beta" not in got and "beta-logs" not in got and "alpha" in got


def test_conditional_deny_is_ignored():
    inv = inventory_for(
        allow("s3:GetObject", "*"),
        deny("s3:*", "*", Condition={"Bool": {"aws:SecureTransport": "false"}}),
    )
    assert table(inv) == {b: (True, False, False) for b in BUCKETS}


def test_conditional_allow_is_kept_and_marked():
    cond = {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}
    inv = inventory_for(allow("s3:GetObject", "arn:aws:s3:::alpha/*", Condition=cond))
    assert table(inv) == {"alpha": (True, False, True)}
    # an unconditional grant of the same access wins
    inv = inventory_for(
        allow("s3:GetObject", "arn:aws:s3:::alpha/*", Condition=cond),
        allow("s3:GetObject", "arn:aws:s3:::alpha/*"),
    )
    assert table(inv) == {"alpha": (True, False, False)}
    # read unconditional, write only under a condition: the row is conditional
    inv = inventory_for(
        allow("s3:GetObject", "arn:aws:s3:::alpha/*"),
        allow("s3:PutObject", "arn:aws:s3:::alpha/*", Condition=cond),
    )
    assert table(inv) == {"alpha": (True, True, True)}


def test_not_action_and_not_resource():
    inv = inventory_for({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})
    assert table(inv) == {b: (True, True, False) for b in BUCKETS}
    inv = inventory_for({"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"})
    assert table(inv) == {}
    inv = inventory_for(
        {"Effect": "Allow", "Action": "s3:GetObject", "NotResource": "arn:aws:s3:::alpha/*"}
    )
    assert sorted(table(inv)) == ["beta", "beta-logs", "gamma"]


def test_user_reach_includes_group_policies_and_names_the_policy():
    inv = inventory_for(
        allow("iam:ChangePassword", "*"),
        kind="user",
        groups=["readers"],
        group_statements=[allow("s3:GetObject", "arn:aws:s3:::gamma/*")],
    )
    (row,) = bucket_reach(inv)
    assert row == Reach(
        principal_arn=f"arn:aws:iam::{A}:user/x",
        bucket_arn="arn:aws:s3:::gamma",
        can_read=True,
        can_write=False,
        conditional=False,
        policy_keys=["group/readers/gp"],
    )
    assert row.to_dict()["policy_keys"] == ["group/readers/gp"]


def test_deny_in_a_group_policy_applies_to_the_user():
    inv = inventory_for(
        allow("s3:*", "*"),
        kind="user",
        groups=["no-gamma"],
        group_statements=[deny("s3:*", ["arn:aws:s3:::gamma", "arn:aws:s3:::gamma/*"])],
    )
    assert "gamma" not in table(inv)


def test_unreadable_policy_and_single_statement_forms():
    inv = inventory_for(allow("s3:GetObject", "*"))
    inv["policies"]["role/x/p"]["document"] = None  # could not be read
    assert bucket_reach(inv) == []
    inv = inventory_for()
    inv["policies"]["role/x/p"]["document"] = {
        "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
    }
    assert len(bucket_reach(inv)) == len(BUCKETS)


def test_missing_sections_are_tolerated():
    assert bucket_reach({}) == []
    assert bucket_reach({"buckets": None, "users": None, "roles": None}) == []


def test_glob_helpers():
    assert glob_match("a*c", "abbbc") and not glob_match("a*c", "abd")
    assert glob_match("a?c", "abc") and not glob_match("a?c", "ac")
    assert glob_match("a.c", "a.c") and not glob_match("a.c", "abc")  # no regex leaks
    assert glob_can_extend("arn:aws:s3:::b*", "arn:aws:s3:::bucket/")
    assert glob_can_extend("arn:aws:s3:::bucket/x/*", "arn:aws:s3:::bucket/")
    assert not glob_can_extend("arn:aws:s3:::bucket", "arn:aws:s3:::bucket/")
    assert not glob_can_extend("arn:aws:s3:::other/*", "arn:aws:s3:::bucket/")
    assert glob_covers_all("*", "arn:aws:s3:::bucket/")
    assert glob_covers_all("arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/")
    assert glob_covers_all("arn:aws:s3:::bu*", "arn:aws:s3:::bucket/")
    assert not glob_covers_all("arn:aws:s3:::bucket/x/*", "arn:aws:s3:::bucket/")
    assert not glob_covers_all("arn:aws:s3:::bucket/?*", "arn:aws:s3:::bucket/")
