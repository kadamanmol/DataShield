"""Effective access engine (app.cloud.access): every step of the wave 2 contract, with a
positive and a negative case. Pure: inventories are schema_version 2 dicts built here."""

import copy
import json

import pytest

from app.cloud.access import ReachRow, effective_reach

A = "111122223333"
B = "444455556666"
KEY_ARN = f"arn:aws:kms:ap-south-1:{A}:key/1111-2222"
ROOT = f"arn:aws:iam::{A}:root"
FIELDS = [
    "principal_arn",
    "principal_kind",
    "bucket_arn",
    "can_read",
    "can_write",
    "decision",
    "via",
    "policy_keys",
    "limits",
    "confidence",
]


def doc(*sts):
    return {"Version": "2012-10-17", "Statement": list(sts)}


def allow(action, resource="*", **kw):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **kw}


def deny(action, resource="*", **kw):
    return {"Effect": "Deny", "Action": action, "Resource": resource, **kw}


COND = {"Condition": {"Bool": {"aws:SecureTransport": "true"}}}
S3_ALL = doc(allow("s3:*"))
S3_READ = doc(allow("s3:GetObject", "arn:aws:s3:::data/*"))


def uarn(name):
    return f"arn:aws:iam::{A}:user/{name}"


def rarn(name):
    return f"arn:aws:iam::{A}:role/{name}"


def barn(name="data"):
    return f"arn:aws:s3:::{name}"


def bucket(name="data", policy=None, **kw):
    b = {
        "name": name,
        "arn": barn(name),
        "region": "ap-south-1",
        "public_access_block": None,
        "encryption": {"algorithm": "AES256", "kms_key_id": None},
        "policy": policy,
        "kms_key_arn": None,
        "errors": [],
    }
    b.update(kw)
    return b


def trust(*principals, **kw):
    return doc(
        {"Effect": "Allow", "Principal": {"AWS": list(principals)}, "Action": "sts:AssumeRole"} | kw
    )


class Inv:
    """Builder for an inventory v2 dict."""

    def __init__(self):
        self.d = {
            "schema_version": 2,
            "account_id": A,
            "regions": ["ap-south-1"],
            "buckets": [],
            "users": [],
            "groups": [],
            "roles": [],
            "policies": {},
            "organization": None,
            "kms_keys": [],
            "rds_instances": [],
            "trails": [],
        }

    def policy(self, key, document):
        self.d["policies"][key] = {
            "name": key.rsplit("/", 1)[-1],
            "aws_managed": False,
            "document": document,
        }
        return key

    def user(self, name, *docs, boundary=None, groups=()):
        keys = [self.policy(f"user/{name}/p{i}", d) for i, d in enumerate(docs)]
        self.d["users"].append(
            {
                "name": name,
                "arn": uarn(name),
                "groups": list(groups),
                "attached_policy_arns": [],
                "inline_policy_keys": keys,
                "permissions_boundary_arn": boundary,
            }
        )
        return self

    def group(self, name, *docs):
        keys = [self.policy(f"group/{name}/p{i}", d) for i, d in enumerate(docs)]
        self.d["groups"].append(
            {
                "name": name,
                "arn": f"arn:aws:iam::{A}:group/{name}",
                "attached_policy_arns": [],
                "inline_policy_keys": keys,
            }
        )
        return self

    def role(self, name, *docs, trust_policy=None, boundary=None, service_linked=False, arn=None):
        keys = [self.policy(f"role/{name}/p{i}", d) for i, d in enumerate(docs)]
        self.d["roles"].append(
            {
                "name": name,
                "arn": arn or rarn(name),
                "service_linked": service_linked,
                "trust_policy": trust_policy or doc(),
                "attached_policy_arns": [],
                "inline_policy_keys": keys,
                "permissions_boundary_arn": boundary,
            }
        )
        return self

    def bucket(self, name="data", policy=None, **kw):
        self.d["buckets"].append(bucket(name, policy, **kw))
        return self

    def key(self, policy, **kw):
        k = {
            "arn": KEY_ARN,
            "id": "1111-2222",
            "region": "ap-south-1",
            "manager": "CUSTOMER",
            "state": "Enabled",
            "rotation_enabled": True,
            "aliases": ["alias/app"],
            "policy": policy,
            "errors": [],
        }
        k.update(kw)
        self.d["kms_keys"].append(k)
        return self

    def org(self, *scps, path=("r-root", "ou-a", A), management=False):
        self.d["organization"] = {
            "id": "o-abc",
            "is_management_account": management,
            "scps": [
                {"id": f"p-{i}", "name": f"scp{i}", "document": d, "attached_to": list(t)}
                for i, (d, t) in enumerate(scps)
            ],
            "account_path": list(path),
        }
        return self

    def reach(self):
        return effective_reach(copy.deepcopy(self.d))


FULL_ACCESS_SCP = (doc(allow("*")), ("r-root", "ou-a", A))


def rows(inv):
    return {(r.principal_arn, r.bucket_arn): r for r in inv.reach()}


def one(inv, principal, bucket_name="data"):
    return rows(inv).get((principal, barn(bucket_name)))


# ---------------------------------------------------------------- shape


def test_row_to_dict_is_exactly_the_contract_json():
    r = one(Inv().user("u", S3_ALL).bucket(), uarn("u"))
    d = r.to_dict()
    assert list(d) == FIELDS
    assert list(d["limits"]) == ["boundary", "scp", "kms", "bucket_policy_deny"]
    assert d == {
        "principal_arn": uarn("u"),
        "principal_kind": "user",
        "bucket_arn": barn(),
        "can_read": True,
        "can_write": True,
        "decision": "allowed",
        "via": ["identity_policy"],
        "policy_keys": ["user/u/p0"],
        "limits": {
            "boundary": "none",
            "scp": "not_available",
            "kms": "not_needed",
            "bucket_policy_deny": "checked",
        },
        "confidence": "effective",
    }
    json.dumps(d)  # plain JSON types only
    assert isinstance(r, ReachRow)


def test_deterministic_order_and_output():
    inv = (
        Inv()
        .user("zed", S3_ALL)
        .user("amy", S3_READ)
        .role("app", S3_ALL)
        .bucket("data")
        .bucket("alpha")
    )
    first = [r.to_dict() for r in inv.reach()]
    assert first == [r.to_dict() for r in inv.reach()]
    keys = [(r["principal_arn"], r["bucket_arn"]) for r in first]
    assert keys == sorted(keys)
    assert (uarn("amy"), barn("alpha")) not in keys  # amy only reads data


def test_no_access_no_row_and_empty_inventory():
    assert Inv().user("u", doc(allow("ec2:*"))).bucket().reach() == []
    assert effective_reach({"schema_version": 2}) == []


def test_read_is_get_object_and_write_is_put_object():
    r = one(Inv().user("u", doc(allow("s3:PutObject"))).bucket(), uarn("u"))
    assert (r.can_read, r.can_write) == (False, True)
    # ListBucket and DeleteObject alone are neither read nor write here.
    assert (
        one(Inv().user("u", doc(allow(["s3:ListBucket", "s3:DeleteObject"]))).bucket(), uarn("u"))
        is None
    )


def test_groups_count_for_users():
    inv = Inv().group("readers", S3_READ).user("u", groups=["readers"]).bucket()
    r = one(inv, uarn("u"))
    assert r.can_read and r.policy_keys == ("group/readers/p0",)


def test_prefix_grant_reaches_the_bucket():
    r = one(
        Inv().user("u", doc(allow("s3:GetObject", "arn:aws:s3:::data/public/*"))).bucket(),
        uarn("u"),
    )
    assert r.can_read


# ---------------------------------------------------------------- step 1: explicit deny


def test_identity_deny_beats_allow():
    inv = Inv().user("u", S3_ALL, doc(deny("s3:GetObject", "arn:aws:s3:::data/*"))).bucket()
    r = one(inv, uarn("u"))
    assert (r.can_read, r.can_write) == (False, True)


def test_deny_on_a_prefix_only_keeps_the_allow():
    inv = Inv().user("u", S3_ALL, doc(deny("s3:*", "arn:aws:s3:::data/secret/*"))).bucket()
    assert one(inv, uarn("u")).can_read


def test_conditional_deny_makes_the_row_conditional():
    inv = Inv().user("u", S3_ALL, doc(deny("s3:GetObject", **COND))).bucket()
    r = one(inv, uarn("u"))
    assert r.can_read and r.decision == "conditional" and r.confidence == "inferred"


def test_bucket_policy_deny_on_one_user():
    policy = doc(
        {
            "Effect": "Deny",
            "Principal": {"AWS": uarn("bad")},
            "Action": "s3:*",
            "Resource": ["arn:aws:s3:::data", "arn:aws:s3:::data/*"],
        }
    )
    inv = Inv().user("bad", S3_ALL).user("good", S3_ALL).bucket(policy=policy)
    assert one(inv, uarn("bad")) is None
    assert one(inv, uarn("good")).can_read
    assert one(inv, uarn("good")).limits["bucket_policy_deny"] == "checked"


def test_bucket_policy_deny_on_the_account_denies_every_identity():
    policy = doc(
        {
            "Effect": "Deny",
            "Principal": {"AWS": ROOT},
            "Action": "s3:PutObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    r = one(Inv().role("app", S3_ALL).bucket(policy=policy), rarn("app"))
    assert (r.can_read, r.can_write) == (True, False)


def test_not_principal_deny():
    policy = doc(
        {
            "Effect": "Deny",
            "NotPrincipal": {"AWS": rarn("admin")},
            "Action": "s3:*",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    inv = Inv().role("admin", S3_ALL).role("app", S3_ALL).bucket(policy=policy)
    assert one(inv, rarn("admin")).can_read
    assert one(inv, rarn("app")) is None


def test_boundary_deny_beats_identity_allow():
    inv = Inv().user("u", S3_ALL, boundary="arn:aws:iam::1:policy/pb")
    inv.d["policies"]["arn:aws:iam::1:policy/pb"] = {
        "name": "pb",
        "aws_managed": False,
        "document": doc(allow("*"), deny("s3:PutObject")),
    }
    r = one(inv.bucket(), uarn("u"))
    assert (r.can_read, r.can_write, r.limits["boundary"]) == (True, False, "checked")


def test_scp_deny():
    scp_deny = (doc(deny("s3:GetObject")), ("ou-a",))
    r = one(Inv().org(FULL_ACCESS_SCP, scp_deny).user("u", S3_ALL).bucket(), uarn("u"))
    assert (r.can_read, r.can_write, r.limits["scp"]) == (False, True, "checked")


def test_scp_conditional_deny():
    scp_deny = (doc(deny("s3:GetObject", **COND)), (A,))
    r = one(
        Inv().org(FULL_ACCESS_SCP, scp_deny).user("u", doc(allow("s3:GetObject"))).bucket(),
        uarn("u"),
    )
    assert r.decision == "conditional"


# ---------------------------------------------------------------- step 2: grants


def test_same_account_bucket_policy_alone_is_enough():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": rarn("app")},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    r = one(Inv().role("app").bucket(policy=policy), rarn("app"))
    assert r.can_read and r.via == ("bucket_policy",) and r.policy_keys == ("bucket/data/policy",)


def test_bucket_policy_naming_own_root_grants_nothing_by_itself():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": ROOT},
            "Action": "s3:*",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    assert one(Inv().role("app").bucket(policy=policy), rarn("app")) is None


def test_both_sides_grant_lists_both_sources():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": rarn("app")},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    r = one(Inv().role("app", S3_READ).bucket(policy=policy), rarn("app"))
    assert r.via == ("identity_policy", "bucket_policy")


def test_conditional_allow_only():
    r = one(Inv().user("u", doc(allow("s3:GetObject", **COND))).bucket(), uarn("u"))
    assert r.decision == "conditional" and r.confidence == "inferred"


def test_unconditional_allow_wins_over_conditional_allow():
    r = one(Inv().user("u", doc(allow("s3:GetObject", **COND)), S3_READ).bucket(), uarn("u"))
    assert r.decision == "allowed" and r.policy_keys == ("user/u/p1",)


def test_row_conditional_when_one_granted_access_is_conditional():
    r = one(Inv().user("u", S3_READ, doc(allow("s3:PutObject", **COND))).bucket(), uarn("u"))
    assert (r.can_read, r.can_write, r.decision) == (True, True, "conditional")


def test_not_action_and_not_resource_allows():
    inv = Inv().user("na", doc({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}))
    inv.user("nr", doc({"Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:s3:::data/*"}))
    inv.user("nx", doc({"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}))
    inv.bucket()
    got = rows(inv)
    assert got[(uarn("na"), barn())].can_read
    assert (uarn("nr"), barn()) not in got
    assert (uarn("nx"), barn()) not in got


# ---------------------------------------------------------------- boundaries


PB = "arn:aws:iam::111122223333:policy/no-s3"


def boundary_inv(bucket_policy=None):
    inv = Inv().role("bounded", S3_ALL, boundary=PB)
    inv.d["policies"][PB] = {
        "name": "no-s3",
        "aws_managed": False,
        "document": doc({"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}),
    }
    return inv.bucket(policy=bucket_policy)


def test_boundary_removes_identity_grant():
    assert one(boundary_inv(), rarn("bounded")) is None


def test_boundary_allows_identity_grant():
    inv = Inv().role("b", S3_READ, boundary=PB)
    inv.d["policies"][PB] = {"name": "pb", "aws_managed": False, "document": doc(allow("s3:*"))}
    r = one(inv.bucket(), rarn("b"))
    assert r.can_read and r.limits["boundary"] == "checked" and r.confidence == "effective"


def test_boundary_does_not_remove_same_account_bucket_policy_grant():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": rarn("bounded")},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    r = one(boundary_inv(policy), rarn("bounded"))
    assert (r.can_read, r.can_write) == (True, False)
    assert r.via == ("bucket_policy",) and r.limits["boundary"] == "checked"


def test_boundary_not_in_policies_is_unknown():
    r = one(Inv().user("u", S3_ALL, boundary="arn:aws:iam::1:policy/missing").bucket(), uarn("u"))
    assert r.limits["boundary"] == "unknown"
    assert r.decision == "conditional" and r.confidence == "inferred"


def test_boundary_field_missing_is_unknown():
    inv = Inv().user("u", S3_ALL).bucket()
    del inv.d["users"][0]["permissions_boundary_arn"]
    assert one(inv, uarn("u")).limits["boundary"] == "unknown"


# ---------------------------------------------------------------- SCPs


def test_scp_not_available_when_organization_is_null():
    assert one(Inv().user("u", S3_ALL).bucket(), uarn("u")).limits["scp"] == "not_available"


def test_every_level_of_the_path_must_allow():
    # FullAWSAccess at root and OU, but the account level only allows ec2.
    inv = (
        Inv()
        .org((doc(allow("*")), ("r-root", "ou-a")), (doc(allow("ec2:*")), (A,)))
        .user("u", S3_ALL)
        .bucket()
    )
    assert one(inv, uarn("u")) is None
    inv = Inv().org(FULL_ACCESS_SCP).user("u", S3_ALL).bucket()
    assert one(inv, uarn("u")).limits["scp"] == "checked"


def test_scp_limits_same_account_bucket_policy_grant():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": rarn("app")},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    inv = Inv().org(FULL_ACCESS_SCP, (doc(deny("s3:*")), (A,))).role("app").bucket(policy=policy)
    assert one(inv, rarn("app")) is None


def test_scp_does_not_limit_external_principals():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{B}:root"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    inv = Inv().org(FULL_ACCESS_SCP, (doc(deny("s3:*")), ("r-root",))).bucket(policy=policy)
    r = one(inv, f"arn:aws:iam::{B}:root")
    assert r.can_read and r.principal_kind == "external_account"
    assert r.limits["scp"] == "checked"


def test_scp_does_not_limit_service_linked_roles():
    slr = f"arn:aws:iam::{A}:role/aws-service-role/ops.amazonaws.com/AWSServiceRoleForOps"
    inv = Inv().org(FULL_ACCESS_SCP, (doc(deny("s3:*")), (A,)))
    inv.role("slr", S3_ALL, service_linked=True, arn=slr).role("app", S3_ALL).bucket()
    assert one(inv, slr).can_read
    assert one(inv, rarn("app")) is None


def test_scp_does_not_apply_to_the_management_account():
    inv = Inv().org((doc(deny("s3:*")), ("r-root",)), path=("r-root", A), management=True)
    r = one(inv.user("u", S3_ALL).bucket(), uarn("u"))
    assert r.can_read and r.limits["scp"] == "checked"


# ---------------------------------------------------------------- other principals


def test_anyone_from_bucket_policy():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    inv = Inv().user("u").bucket(policy=policy).bucket("private")
    got = rows(inv)
    r = got[("*", barn())]
    assert (r.principal_kind, r.can_read, r.can_write, r.decision) == (
        "anyone",
        True,
        False,
        "allowed",
    )
    assert r.via == ("bucket_policy",) and r.confidence == "effective"
    assert ("*", barn("private")) not in got
    assert r.policy_keys == ("bucket/data/policy",)
    # A public grant is reported once, as the anyone row, not as a row per identity.
    assert (uarn("u"), barn()) not in got


def test_anyone_conditional():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": "*"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
            **COND,
        }
    )
    r = one(Inv().bucket(policy=policy), "*")
    assert r.decision == "conditional" and r.confidence == "inferred"


def test_not_principal_allow_is_anyone():
    policy = doc(
        {
            "Effect": "Allow",
            "NotPrincipal": {"AWS": f"arn:aws:iam::{B}:root"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    assert one(Inv().bucket(policy=policy), "*").can_read


def test_external_account_needs_the_bucket_policy():
    ext_role = f"arn:aws:iam::{B}:role/partner"
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": [ext_role]},
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    inv = Inv().bucket(policy=policy).bucket("other")
    got = rows(inv)
    r = got[(f"arn:aws:iam::{B}:root", barn())]
    assert (r.principal_kind, r.can_read, r.can_write) == ("external_account", True, True)
    assert (f"arn:aws:iam::{B}:root", barn("other")) not in got
    # The own account in a bucket policy is not an external account.
    own = doc({"Effect": "Allow", "Principal": {"AWS": A}, "Action": "s3:*", "Resource": "*"})
    assert [r.principal_kind for r in Inv().bucket(policy=own).reach()] == []


def test_external_account_denied_by_bucket_policy():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": B},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        },
        {
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        },
    )
    assert Inv().bucket(policy=policy).reach() == []


def test_aws_service_principal():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"Service": "logging.s3.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    r = one(Inv().bucket(policy=policy), "logging.s3.amazonaws.com")
    assert (r.principal_kind, r.can_read, r.can_write) == ("aws_service", False, True)


def test_external_account_named_by_specific_role_is_conditional():
    # A bucket policy that grants a single role of another account trusts only that role,
    # not the whole account; since we model the account as one principal the row is surfaced
    # conservatively as conditional, not a clean allow.
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{B}:role/partner"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    r = one(Inv().bucket(policy=policy), f"arn:aws:iam::{B}:root")
    assert (r.principal_kind, r.can_read, r.decision, r.confidence) == (
        "external_account",
        True,
        "conditional",
        "inferred",
    )


def test_external_account_root_is_a_clean_allow():
    # Contrast: trusting the account root (or bare account id) is a definite allow.
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{B}:root"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    r = one(Inv().bucket(policy=policy), f"arn:aws:iam::{B}:root")
    assert (r.principal_kind, r.can_read, r.decision) == ("external_account", True, "allowed")


def test_federated_principal_is_surfaced_not_dropped():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"Federated": "cognito-identity.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    r = one(Inv().bucket(policy=policy), "cognito-identity.amazonaws.com")
    assert (r.principal_kind, r.can_read, r.can_write) == ("external_unknown", True, False)


def test_canonical_user_principal_is_surfaced_not_dropped():
    policy = doc(
        {
            "Effect": "Allow",
            "Principal": {"CanonicalUser": "79a59df900b949e55d96a1e698fbaced"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
    )
    r = one(Inv().bucket(policy=policy), "79a59df900b949e55d96a1e698fbaced")
    assert r is not None and r.principal_kind == "external_unknown" and r.can_read


def test_bucket_policy_not_read_is_unknown():
    inv = Inv().user("u", S3_ALL).bucket()
    del inv.d["buckets"][0]["policy"]
    r = one(inv, uarn("u"))
    assert r.limits["bucket_policy_deny"] == "unknown"
    assert (r.decision, r.confidence) == ("conditional", "inferred")


# ---------------------------------------------------------------- step 3: SSE-KMS


def kms_bucket(inv, key_policy, **key_kw):
    return inv.key(key_policy, **key_kw).bucket(
        encryption={"algorithm": "aws:kms", "kms_key_id": KEY_ARN}, kms_key_arn=KEY_ARN
    )


def key_policy(*sts):
    return doc(*sts)


def test_kms_key_policy_names_the_role():
    kp = key_policy(
        {
            "Effect": "Allow",
            "Principal": {"AWS": rarn("app")},
            "Action": "kms:Decrypt",
            "Resource": "*",
        }
    )
    r = one(kms_bucket(Inv().role("app", S3_ALL), kp), rarn("app"))
    assert r.can_read and r.limits["kms"] == "checked" and r.confidence == "effective"


def test_kms_blocks_read_but_not_write():
    kp = key_policy(
        {"Effect": "Allow", "Principal": {"AWS": rarn("other")}, "Action": "kms:*", "Resource": "*"}
    )
    r = one(kms_bucket(Inv().role("app", S3_ALL), kp), rarn("app"))
    assert (r.can_read, r.can_write, r.limits["kms"]) == (False, True, "checked")
    # Read only and no decrypt: no row at all.
    assert one(kms_bucket(Inv().role("app", S3_READ), kp), rarn("app")) is None


def test_kms_delegated_to_account_needs_identity_decrypt():
    kp = key_policy(
        {"Effect": "Allow", "Principal": {"AWS": ROOT}, "Action": "kms:*", "Resource": "*"}
    )
    with_kms = Inv().role("app", S3_READ, doc(allow("kms:Decrypt", KEY_ARN)))
    assert one(kms_bucket(with_kms, kp), rarn("app")).can_read
    assert one(kms_bucket(Inv().role("app", S3_READ), kp), rarn("app")) is None


def test_kms_identity_deny_on_decrypt():
    kp = key_policy({"Effect": "Allow", "Principal": "*", "Action": "kms:Decrypt", "Resource": "*"})
    inv = Inv().role("app", S3_READ, doc(deny("kms:Decrypt")))
    assert one(kms_bucket(inv, kp), rarn("app")) is None


def test_kms_key_policy_unknown():
    r = one(kms_bucket(Inv().role("app", S3_READ), None), rarn("app"))
    assert r.can_read and r.limits["kms"] == "unknown"
    assert (r.decision, r.confidence) == ("conditional", "inferred")


def test_kms_key_not_in_the_inventory_is_unknown():
    inv = (
        Inv()
        .role("app", S3_READ)
        .bucket(
            encryption={"algorithm": "aws:kms", "kms_key_id": "arn:aws:kms:x:999999999999:key/z"},
            kms_key_arn="arn:aws:kms:x:999999999999:key/z",
        )
    )
    assert one(inv, rarn("app")).limits["kms"] == "unknown"


def test_kms_not_needed_for_aws_managed_or_default_keys():
    aws_key = (
        Inv()
        .role("app", S3_READ)
        .key(None, manager="AWS")
        .bucket(encryption={"algorithm": "aws:kms", "kms_key_id": KEY_ARN}, kms_key_arn=KEY_ARN)
    )
    assert one(aws_key, rarn("app")).limits["kms"] == "not_needed"
    default = (
        Inv().role("app", S3_READ).bucket(encryption={"algorithm": "aws:kms", "kms_key_id": None})
    )
    assert one(default, rarn("app")).limits["kms"] == "not_needed"


def test_kms_key_by_alias_and_disabled_key():
    kp = key_policy({"Effect": "Allow", "Principal": "*", "Action": "kms:Decrypt", "Resource": "*"})
    inv = (
        Inv()
        .role("app", S3_READ)
        .key(kp)
        .bucket(encryption={"algorithm": "aws:kms", "kms_key_id": "alias/app"}, kms_key_arn=None)
    )
    assert one(inv, rarn("app")).limits["kms"] == "checked"
    disabled = kms_bucket(Inv().role("app", S3_READ), kp, state="Disabled")
    assert one(disabled, rarn("app")) is None


def test_kms_external_account_and_anyone():
    bp = doc(
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        },
        {
            "Effect": "Allow",
            "Principal": {"AWS": B},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        },
    )
    kp = key_policy(
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{B}:root"},
            "Action": "kms:Decrypt",
            "Resource": "*",
        }
    )
    inv = (
        Inv()
        .key(kp)
        .bucket(
            policy=bp,
            encryption={"algorithm": "aws:kms", "kms_key_id": KEY_ARN},
            kms_key_arn=KEY_ARN,
        )
    )
    got = rows(inv)
    assert got[(f"arn:aws:iam::{B}:root", barn())].can_read
    assert ("*", barn()) not in got  # anyone cannot decrypt


# ---------------------------------------------------------------- step 4: role chains


def test_user_reaches_through_assumed_role():
    inv = (
        Inv()
        .user("dev", doc(allow("sts:AssumeRole", rarn("reader"))))
        .role("reader", S3_READ, trust_policy=trust(uarn("dev")))
        .bucket()
    )
    r = one(inv, uarn("dev"))
    assert r.can_read and r.decision == "allowed"
    assert r.via == ("identity_policy", f"assumed_role:{rarn('reader')}")
    assert r.policy_keys == ("role/reader/p0", "user/dev/p0")


def test_chain_needs_identity_permission_and_trust():
    no_identity = Inv().user("dev").role("reader", S3_READ, trust_policy=trust(uarn("dev")))
    assert one(no_identity.bucket(), uarn("dev")) is None
    no_trust = (
        Inv()
        .user("dev", doc(allow("sts:AssumeRole")))
        .role("reader", S3_READ, trust_policy=trust(uarn("someone")))
    )
    assert one(no_trust.bucket(), uarn("dev")) is None
    # Trust in the account root delegates to the identity policy.
    root_trust = (
        Inv()
        .user("dev", doc(allow("sts:AssumeRole")))
        .role("reader", S3_READ, trust_policy=trust(ROOT))
    )
    assert one(root_trust.bucket(), uarn("dev")).can_read


def test_conditional_trust_makes_chain_conditional():
    inv = (
        Inv()
        .user("dev", doc(allow("sts:AssumeRole")))
        .role(
            "reader",
            S3_READ,
            trust_policy=trust(
                uarn("dev"), Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}
            ),
        )
        .bucket()
    )
    assert one(inv, uarn("dev")).decision == "conditional"


def chain_inv(length):
    inv = Inv().user("start", doc(allow("sts:AssumeRole")))
    prev = uarn("start")
    for i in range(1, length + 1):
        last = i == length
        inv.role(
            f"r{i}",
            *([S3_READ] if last else []),
            doc(allow("sts:AssumeRole")),
            trust_policy=trust(prev),
        )
        prev = rarn(f"r{i}")
    return inv.bucket()


def test_chain_depth_three_reaches_four_does_not():
    r = one(chain_inv(3), uarn("start"))
    assert r.via == ("identity_policy", *(f"assumed_role:{rarn(f'r{i}')}" for i in (1, 2, 3)))
    assert one(chain_inv(4), uarn("start")) is None
    # r1 is three hops from r4 in the 4-chain.
    assert one(chain_inv(4), rarn("r1")).can_read


def test_chain_cycle_terminates():
    inv = (
        Inv()
        .role("a", doc(allow("sts:AssumeRole")), trust_policy=trust(rarn("b")))
        .role("b", doc(allow("sts:AssumeRole")), trust_policy=trust(rarn("a")))
        .role("c", S3_READ, trust_policy=trust(rarn("b")))
        .bucket()
    )
    got = rows(inv)
    assert got[(rarn("a"), barn())].via[-2:] == (
        f"assumed_role:{rarn('b')}",
        f"assumed_role:{rarn('c')}",
    )
    assert got[(rarn("b"), barn())].via == ("identity_policy", f"assumed_role:{rarn('c')}")
    # No row claims a role reaches through itself.
    for r in got.values():
        assert f"assumed_role:{r.principal_arn}" not in r.via


def test_direct_access_is_preferred_over_chain():
    inv = (
        Inv()
        .user("dev", S3_READ, doc(allow("sts:AssumeRole")))
        .role("reader", S3_ALL, trust_policy=trust(uarn("dev")))
        .bucket()
    )
    r = one(inv, uarn("dev"))
    # Read is direct; write only through the role.
    assert (r.can_read, r.can_write) == (True, True)
    assert r.via == ("identity_policy", f"assumed_role:{rarn('reader')}")


def test_chained_role_boundary_shows_in_limits():
    inv = (
        Inv()
        .user("dev", doc(allow("sts:AssumeRole")))
        .role("reader", S3_READ, trust_policy=trust(uarn("dev")), boundary=PB)
    )
    inv.d["policies"][PB] = {"name": "pb", "aws_managed": False, "document": doc(allow("s3:*"))}
    assert one(inv.bucket(), uarn("dev")).limits["boundary"] == "checked"


def test_scp_deny_on_assume_role_breaks_the_chain():
    inv = (
        Inv()
        .org(FULL_ACCESS_SCP, (doc(deny("sts:AssumeRole")), (A,)))
        .user("dev", doc(allow("sts:AssumeRole")))
        .role("reader", S3_READ, trust_policy=trust(uarn("dev")))
        .bucket()
    )
    assert one(inv, uarn("dev")) is None


# ---------------------------------------------------------------- step 7: confidence


@pytest.mark.parametrize(
    ("decision", "unknown", "confidence"),
    [
        ("allowed", False, "effective"),
        ("conditional", False, "inferred"),
        ("conditional", True, "inferred"),
    ],
)
def test_confidence(decision, unknown, confidence):
    d = S3_READ if decision == "allowed" else doc(allow("s3:GetObject", **COND))
    inv = Inv().user("u", d, boundary="arn:x:missing" if unknown else None).bucket()
    r = one(inv, uarn("u"))
    assert (r.decision, r.confidence) == (decision, confidence)


def test_external_account_is_reported_only_where_a_policy_names_it():
    named = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": B},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::shared/*",
        }
    )
    public = doc(
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::site/*",
        }
    )
    got = rows(Inv().bucket("shared", policy=named).bucket("site", policy=public))
    assert sorted(got) == [("*", barn("site")), (f"arn:aws:iam::{B}:root", barn("shared"))]
