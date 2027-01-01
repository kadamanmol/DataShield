"""Full schema_version 2 scan of the version 2 synthetic account against
synthetic-environment/aws/answer_sheet_v2.json.

`reference_reach` and `expected_findings_v2` below are small reference readings of the
wave 2 contract (effective access steps 1-7 and the cloud rules v2 table), used only to
prove the answer sheet is consistent with the inventory the scanner produces. The real
engine (app.cloud.access) and rules (app.rules) are built and tested on their own; the
answer sheet is what they are compared with."""

import json
import re
from datetime import datetime, timedelta

import pytest

from app.cloud.aws import SCANNER_VERSIONS, scan
from tests.unit.cloud.synthetic import load_build_account
from tests.unit.cloud.test_inventory import BUCKET_KEYS, ROLE_KEYS, USER_KEYS
from tests.unit.cloud.test_inventory import expected_findings as expected_findings_v1

TOP_KEYS_V2 = {
    "schema_version",
    "scanner_version",
    "account_id",
    "scanned_at",
    "partial",
    "coverage",
    "account",
    "regions",
    "buckets",
    "users",
    "groups",
    "roles",
    "policies",
    "organization",
    "rds_instances",
    "kms_keys",
    "trails",
    "errors",
}
RDS_KEYS = {
    "id",
    "arn",
    "region",
    "engine",
    "publicly_accessible",
    "storage_encrypted",
    "kms_key_arn",
    "backup_retention_days",
    "deletion_protection",
    "iam_auth_enabled",
    "tags",
    "errors",
}
KMS_KEYS = {
    "arn",
    "id",
    "region",
    "manager",
    "state",
    "rotation_enabled",
    "aliases",
    "policy",
    "errors",
}
TRAIL_KEYS = {
    "name",
    "arn",
    "home_region",
    "is_multi_region",
    "is_logging",
    "log_file_validation",
    "kms_key_arn",
    "s3_bucket_name",
    "has_management_events",
}


@pytest.fixture(scope="module")
def build():
    return load_build_account()


@pytest.fixture(scope="module")
def raw_inventory(build):
    with build.synthetic_account(version=2) as session:
        return scan(session, build.ACCOUNT_ID, regions=build.SCAN_REGIONS)


@pytest.fixture(scope="module")
def inventory(build, raw_inventory):
    return build.fill_unsimulated(json.loads(json.dumps(raw_inventory)))


@pytest.fixture(scope="module")
def sheet(build, inventory):
    return build.resolved_answer_sheet(inventory)


def test_shape_matches_schema_version_2(build, raw_inventory):
    inv = raw_inventory
    assert set(inv) == TOP_KEYS_V2  # no "reach": the engine computes it
    assert inv["schema_version"] == 2
    assert inv["scanner_version"] == SCANNER_VERSIONS[2] == "aws-scanner/2.0.0"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", inv["scanned_at"])
    assert inv["partial"] is False and inv["errors"] == []
    assert inv["regions"] == build.SCAN_REGIONS
    assert inv["organization"] is None  # not in an organization (the usual case)
    assert all(set(b) == BUCKET_KEYS | {"policy", "kms_key_arn"} for b in inv["buckets"])
    assert all(set(u) == USER_KEYS | {"permissions_boundary_arn"} for u in inv["users"])
    assert all(set(r) == ROLE_KEYS | {"permissions_boundary_arn"} for r in inv["roles"])
    assert all(set(d) == RDS_KEYS for d in inv["rds_instances"])
    assert all(set(k) == KMS_KEYS for k in inv["kms_keys"])
    assert all(TRAIL_KEYS <= set(t) for t in inv["trails"])
    statuses = {c["permission"]: c["status"] for c in inv["coverage"]}
    assert set(statuses.values()) <= {"ok", "not_tested"}
    assert statuses["rds:DescribeDBInstances"] == statuses["kms:GetKeyPolicy"] == "ok"
    assert statuses["ec2:DescribeRegions"] == "not_tested"  # regions were configured
    assert statuses["organizations:DescribeOrganization"] == "not_tested"
    json.dumps(inv)


def test_no_secret_or_full_key_id_in_the_inventory(raw_inventory):
    text = json.dumps(raw_inventory)
    assert not re.search(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b", text)
    assert "SecretAccessKey" not in text and "SessionToken" not in text
    assert "Synthetic-Only" not in text  # the RDS master password given to moto
    assert "MasterUsername" not in text and "Endpoint" not in text


def test_inventory_facts(build, inventory):
    keys = build.key_arns(inventory)
    buckets = {b["name"]: b for b in inventory["buckets"]}
    assert buckets[build.PRIVATE_RECORDS]["kms_key_arn"] == keys[build.RECORDS_KEY_ALIAS]
    assert buckets[build.KMS_VAULT]["kms_key_arn"] == keys[build.VAULT_KEY_ALIAS]
    assert buckets[build.OPEN_CONFIG]["kms_key_arn"] is None  # AES256
    assert buckets[build.PUBLIC_SITE]["policy"]["Statement"][0]["Principal"] == "*"
    assert buckets[build.PUBLIC_ACL]["policy"] is None
    assert buckets[build.FINANCE]["policy"]["Statement"][0]["Effect"] == "Deny"
    roles = {r["name"]: r for r in inventory["roles"]}
    boundary = roles[build.BOUNDED_ROLE]["permissions_boundary_arn"]
    assert boundary.endswith(f":policy/{build.NO_S3_BOUNDARY}")
    assert inventory["policies"][boundary]["document"]["Statement"][0]["NotAction"] == "s3:*"
    assert roles[build.AUDITOR_ROLE]["permissions_boundary_arn"].endswith(build.READ_ONLY_BOUNDARY)
    assert roles[build.PIPELINE_ROLE]["permissions_boundary_arn"] is None
    dbs = {d["id"]: d for d in inventory["rds_instances"]}
    assert dbs[build.PUBLIC_DB]["publicly_accessible"] is True
    assert dbs[build.PRIVATE_DB]["kms_key_arn"] == keys[build.RECORDS_KEY_ALIAS]
    (trail,) = inventory["trails"]
    assert trail["name"] == build.REGIONAL_TRAIL and trail["is_logging"] is True
    assert {k["manager"] for k in inventory["kms_keys"]} == {"CUSTOMER"}


def test_scan_without_regions_reads_the_enabled_regions(build):
    with build.synthetic_account(version=2) as session:
        inv = scan(session, build.ACCOUNT_ID)
    assert len(inv["regions"]) > 10 and "ap-south-1" in inv["regions"]
    assert "ap-east-1" not in inv["regions"]  # not opted in
    assert {d["id"] for d in inv["rds_instances"]} == {build.PUBLIC_DB, build.PRIVATE_DB}
    assert inv["partial"] is False
    cov = {c["permission"]: c["status"] for c in inv["coverage"]}
    assert cov["ec2:DescribeRegions"] == "ok"


def test_bad_region_name_or_schema_version_is_refused(build):
    with build.synthetic_account() as session:
        with pytest.raises(ValueError):
            scan(session, build.ACCOUNT_ID, regions=["us-east-1", "nowhere"])
        with pytest.raises(ValueError):
            scan(session, build.ACCOUNT_ID, schema_version=3)


def test_refused_region_gives_a_partial_scan_that_completes(build):
    with build.synthetic_account(version=2) as session:
        build.deny_operation(session, "rds", "DescribeDBInstances", region="ap-south-1")
        build.deny_operation(session, "kms", "GetKeyRotationStatus")
        inv = scan(session, build.ACCOUNT_ID, regions=build.SCAN_REGIONS)
    assert inv["partial"] is True
    assert inv["rds_instances"] == []  # us-east-1 answered (none there); ap-south-1 refused
    assert {"service": "rds", "operation": "DescribeDBInstances", "code": "AccessDenied",
            "resource": "region/ap-south-1"} in inv["errors"]  # fmt: skip
    assert all(k["rotation_enabled"] is None for k in inv["kms_keys"])
    assert all(k["errors"] for k in inv["kms_keys"])
    assert len(inv["buckets"]) == 8 and len(inv["trails"]) == 1  # the rest is complete


def test_region_list_refused_leaves_regional_services_unknown(build):
    with build.synthetic_account(version=2) as session:
        build.deny_operation(session, "ec2", "DescribeRegions")
        inv = scan(session, build.ACCOUNT_ID)
    assert inv["partial"] is True
    assert inv["regions"] is None
    assert inv["rds_instances"] is None and inv["kms_keys"] is None and inv["trails"] is None
    assert len(inv["buckets"]) == 8


def test_helpers(build, inventory):
    inv = build.synthetic_inventory(version=2)
    assert inv["schema_version"] == 2 and "reach" not in inv
    assert inv["account"]["root"]["mfa_active"] is False
    assert build.synthetic_inventory()["schema_version"] == 1  # default stays version 1
    assert build.answer_sheet()["schema_version"] == 1
    assert build.answer_sheet(2)["schema_version"] == 2
    resolved = build.resolved_answer_sheet(inventory)
    assert all(f["subject_arn"] for f in resolved["findings"])


# --- reference reading of the effective access steps (to check the answer sheet) -------

READ, WRITE = "s3:GetObject", "s3:PutObject"


def _list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _statements(doc):
    return _list((doc or {}).get("Statement"))


def _wild(pattern, value, ci):
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, value, re.I if ci else 0) is not None


def _action(st, action):
    if "Action" in st:
        return any(_wild(p, action, True) for p in _list(st["Action"]))
    return not any(_wild(p, action, True) for p in _list(st.get("NotAction")))


def _resource(st, resource):
    if "Resource" in st:
        return any(_wild(p, resource, False) for p in _list(st["Resource"]))
    return not any(_wild(p, resource, False) for p in _list(st.get("NotResource")))


def _principals(st):
    p = st.get("Principal")
    if p == "*":
        return ["*"]
    return _list(p.get("AWS")) if isinstance(p, dict) else []


def _decide(stmts, action, resource):
    """(allowed, denied, conditional) for statements that apply to the principal."""
    allowed = denied = cond = False
    keys = set()
    for key, st in stmts:
        if not (_action(st, action) and _resource(st, resource)):
            continue
        if st.get("Effect") == "Deny":
            if st.get("Condition"):
                cond = True
            else:
                denied = True
        elif st.get("Effect") == "Allow":
            allowed = True
            keys.add(key)
            cond = cond or bool(st.get("Condition"))
    return allowed, denied, cond, keys


def _identity(inv, ident):
    keys = list(ident["attached_policy_arns"]) + list(ident["inline_policy_keys"])
    groups = {g["name"]: g for g in inv["groups"]}
    for g in ident.get("groups", []):
        keys += groups[g]["attached_policy_arns"] + groups[g]["inline_policy_keys"]
    return [(k, st) for k in keys for st in _statements(inv["policies"][k]["document"])]


def _kms(inv, bucket, principal, identity_stmts):
    """'checked'/'not_needed'/'unknown' and whether kms:Decrypt is granted."""
    arn = bucket.get("kms_key_arn")
    if not arn:
        return "not_needed", True
    key = next((k for k in inv["kms_keys"] if k["arn"] == arn), None)
    if key is None or key["policy"] is None:
        return "unknown", True
    if key["manager"] != "CUSTOMER":
        return "not_needed", True
    root = f"arn:aws:iam::{inv['account_id']}:root"
    delegates = False
    for st in _statements(key["policy"]):
        if st.get("Effect") != "Allow" or not _action(st, "kms:Decrypt"):
            continue
        who = _principals(st)
        if principal in who or "*" in who:
            return "checked", True
        delegates = delegates or root in who
    if delegates:
        ok = _decide(identity_stmts, "kms:Decrypt", arn)
        return "checked", ok[0] and not ok[1]
    return "checked", False


def _direct(inv, ident, kind, bucket):
    stmts = _identity(inv, ident)
    bpol = bucket.get("policy")
    bstmts = [
        (f"bucket/{bucket['name']}/policy", st)
        for st in _statements(bpol)
        if ident["arn"] in _principals(st)
    ]
    boundary_arn = ident.get("permissions_boundary_arn")
    boundary = (
        [(boundary_arn, st) for st in _statements(inv["policies"][boundary_arn]["document"])]
        if boundary_arn
        else None
    )
    resource = f"{bucket['arn']}/*"
    result, keys, cond_any = {}, set(), False
    via = set()
    for action in (READ, WRITE):
        ia, idn, ic, ik = _decide(stmts, action, resource)
        ba, bdn, bc, bk = _decide(bstmts, action, resource)
        if boundary is not None:
            xa, xdn, xc, _ = _decide(boundary, action, resource)
        else:
            xa, xdn, xc = True, False, False
        if idn or bdn or xdn:
            result[action] = False
            continue
        by_identity = ia and xa
        ok = by_identity or ba
        result[action] = ok
        if ok:
            cond_any = cond_any or (ic and by_identity) or (bc and ba) or xc
            if by_identity:
                keys |= ik
                via.add("identity_policy")
            if ba:
                keys |= bk
                via.add("bucket_policy")
    kms = "not_needed"
    if result[READ]:
        kms, granted = _kms(inv, bucket, ident["arn"], stmts)
        result[READ] = granted
    elif bucket.get("kms_key_arn"):
        kms = "checked"
    if not (result[READ] or result[WRITE]):
        return None
    decision = "conditional" if cond_any or kms == "unknown" else "allowed"
    limits = {
        "boundary": "checked" if boundary is not None else "none",
        "scp": "not_available",
        "kms": kms,
        "bucket_policy_deny": "checked",
    }
    return {
        "principal_arn": ident["arn"],
        "principal_kind": kind,
        "bucket_arn": bucket["arn"],
        "can_read": result[READ],
        "can_write": result[WRITE],
        "decision": decision,
        "via": [v for v in ("identity_policy", "bucket_policy") if v in via],
        "policy_keys": sorted(keys),
        "limits": limits,
        "confidence": "effective"
        if decision == "allowed" and "unknown" not in limits.values()
        else "inferred",
    }


def reference_reach(inv):
    idents = [(u, "user") for u in inv["users"]] + [(r, "role") for r in inv["roles"]]
    direct = {}
    for ident, kind in idents:
        for bucket in inv["buckets"]:
            row = _direct(inv, ident, kind, bucket)
            if row:
                direct[(ident["arn"], bucket["arn"])] = row
    rows = dict(direct)
    # role chains, one hop is all the synthetic account needs (depth 1 of at most 3)
    root = f"arn:aws:iam::{inv['account_id']}:root"
    for ident, kind in idents:
        stmts = _identity(inv, ident)
        for role in inv["roles"]:
            if role["arn"] == ident["arn"]:
                continue
            allow, deny, _, hop_keys = _decide(stmts, "sts:AssumeRole", role["arn"])
            trusted = any(
                st.get("Effect") == "Allow" and {ident["arn"], root, "*"} & set(_principals(st))
                for st in _statements(role["trust_policy"])
            )
            if not (allow and not deny and trusted):
                continue
            for (p, b), row in direct.items():
                if p != role["arn"] or (ident["arn"], b) in rows:
                    continue
                chained = dict(row, principal_arn=ident["arn"], principal_kind=kind)
                chained["via"] = row["via"] + [f"assumed_role:{role['arn']}"]
                chained["policy_keys"] = sorted(set(row["policy_keys"]) | hop_keys)
                rows[(ident["arn"], b)] = chained
    # bucket policy principals outside the account
    for bucket in inv["buckets"]:
        for st in _statements(bucket.get("policy")):
            if st.get("Effect") != "Allow":
                continue
            for who in _principals(st):
                acct = who.split(":")[4] if who.startswith("arn:") else None
                if who != "*" and acct == inv["account_id"]:
                    continue
                resource = f"{bucket['arn']}/*"
                r = _action(st, READ) and _resource(st, resource)
                w = _action(st, WRITE) and _resource(st, resource)
                if not (r or w):
                    continue
                cond = bool(st.get("Condition"))
                rows[(who, bucket["arn"])] = {
                    "principal_arn": who,
                    "principal_kind": "anyone" if who == "*" else "external_account",
                    "bucket_arn": bucket["arn"],
                    "can_read": r,
                    "can_write": w,
                    "decision": "conditional" if cond else "allowed",
                    "via": ["bucket_policy"],
                    "policy_keys": [f"bucket/{bucket['name']}/policy"],
                    "limits": {
                        "boundary": "none",
                        "scp": "not_available",
                        "kms": "not_needed",
                        "bucket_policy_deny": "checked",
                    },  # fmt: skip
                    "confidence": "inferred" if cond else "effective",
                }
    return [rows[k] for k in sorted(rows)]


def test_reach_rows_follow_from_the_inventory(sheet, inventory):
    expected = [{k: v for k, v in r.items() if k != "why"} for r in sheet["reach"]]
    assert sheet["reach_complete"] is True
    assert expected == sorted(expected, key=lambda r: (r["principal_arn"], r["bucket_arn"]))
    assert reference_reach(inventory) == expected


def test_reach_rows_name_only_what_the_inventory_has(sheet, inventory):
    arns = {u["arn"]: "user" for u in inventory["users"]}
    arns |= {r["arn"]: "role" for r in inventory["roles"]}
    buckets = {b["arn"]: b for b in inventory["buckets"]}
    for row in sheet["reach"]:
        assert row["bucket_arn"] in buckets
        kind = arns.get(row["principal_arn"])
        assert row["principal_kind"] == (kind or row["principal_kind"])
        if kind is None:
            assert row["principal_kind"] in ("anyone", "external_account")
        for key in row["policy_keys"]:
            if key.startswith("bucket/"):
                name = key.split("/")[1]
                assert buckets[f"arn:aws:s3:::{name}"]["policy"], key
            else:
                assert key in inventory["policies"], key
        for hop in row["via"]:
            if hop.startswith("assumed_role:"):
                assert arns[hop.split(":", 1)[1]] == "role"
        encrypted = bool(buckets[row["bucket_arn"]]["kms_key_arn"])
        assert (row["limits"]["kms"] == "checked") is encrypted


# --- reference reading of the rule tables (to check the answer sheet's findings) -------


def _reach_findings(reach):
    hits = set()
    for r in reach:
        if r["principal_kind"] == "anyone" and r["can_read"] and r["decision"] == "allowed":
            hits.add(("AWS-ACCESS-001", r["bucket_arn"], "high"))
        if r["principal_kind"] == "external_account" and r["can_read"]:
            hits.add(("AWS-ACCESS-002", r["bucket_arn"], "medium"))
    return hits


def expected_findings_v2(inv, reach):
    hits = expected_findings_v1(inv)
    access = _reach_findings(reach)
    replaced = {arn for rule, arn, _ in access if rule == "AWS-ACCESS-001"}
    hits = {h for h in hits if not (h[0] == "AWS-S3-001" and h[1] in replaced)}
    hits |= access
    for d in inv["rds_instances"]:
        if d["publicly_accessible"] is True:
            hits.add(("AWS-RDS-001", d["arn"], "high"))
        if d["storage_encrypted"] is False:
            hits.add(("AWS-RDS-002", d["arn"], "medium"))
        if d["backup_retention_days"] == 0:
            hits.add(("AWS-RDS-003", d["arn"], "medium"))
    for k in inv["kms_keys"]:
        if k["manager"] != "CUSTOMER":
            continue
        if k["state"] == "Enabled" and k["rotation_enabled"] is False:
            hits.add(("AWS-KMS-001", k["arn"], "low"))
        for st in _statements(k["policy"]):
            p = st.get("Principal")
            anyone = p == "*" or (isinstance(p, dict) and "*" in _list(p.get("AWS")))
            if st.get("Effect") == "Allow" and anyone and not st.get("Condition"):
                hits.add(("AWS-KMS-002", k["arn"], "high"))
    trails = inv["trails"]
    if not any(
        t["is_multi_region"] and t["is_logging"] and t["has_management_events"] for t in trails
    ):
        hits.add(("AWS-CT-001", f"arn:aws:iam::{inv['account_id']}:root", "high"))
    for t in trails:
        if t["is_logging"] and t["log_file_validation"] is False:
            hits.add(("AWS-CT-002", t["arn"], "low"))
    return hits


def test_answer_sheet_findings_follow_from_the_inventory(sheet, inventory):
    listed = {(f["rule_id"], f["subject_arn"], f["severity"]) for f in sheet["findings"]}
    assert len(listed) == len(sheet["findings"]) == sheet["findings_total"] == 25
    assert expected_findings_v2(inventory, sheet["reach"]) == listed
    by_sev = {}
    for _, _, sev in listed:
        by_sev[sev] = by_sev.get(sev, 0) + 1
    assert by_sev == sheet["findings_by_severity"] == {"high": 8, "medium": 7, "low": 10}
    fired = {(r, s) for r, s, _ in listed}
    subjects = {b["arn"] for b in inventory["buckets"]}
    subjects |= {u["arn"] for u in inventory["users"]} | {r["arn"] for r in inventory["roles"]}
    subjects |= {d["arn"] for d in inventory["rds_instances"]}
    subjects |= {k["arn"] for k in inventory["kms_keys"]}
    subjects |= {t["arn"] for t in inventory["trails"]}
    subjects.add(f"arn:aws:iam::{inventory['account_id']}:root")
    for item in sheet["must_not_fire"]:
        assert (item["rule_id"], item["subject_arn"]) not in fired, item
    for item in sheet["findings"] + sheet["must_not_fire"]:
        assert item["subject_arn"] in subjects, item
    # every v2 rule fires at least once on this account
    rules = {r for r, _, _ in listed}
    for rule in ("RDS-001", "RDS-002", "RDS-003", "KMS-001", "KMS-002", "CT-001", "CT-002",
                 "ACCESS-001", "ACCESS-002"):  # fmt: skip
        assert f"AWS-{rule}" in rules


def test_v1_findings_of_the_v2_account_are_the_v1_sheet_minus_the_replaced_one(build, sheet):
    v1 = {(f["rule_id"], f["subject_arn"]) for f in build.answer_sheet(1)["findings"]}
    v2 = {(f["rule_id"], f["subject_arn"]) for f in sheet["findings"]}
    assert v1 - v2 == {("AWS-S3-001", f"arn:aws:s3:::{build.PUBLIC_SITE}")}


def test_fill_unsimulated_works_on_version_2(inventory):
    at = datetime.fromisoformat(inventory["scanned_at"].replace("Z", "+00:00"))
    users = {u["name"]: u for u in inventory["users"]}
    (key,) = users["ds-synth-analyst"]["access_keys"]
    created = datetime.fromisoformat(key["created_at"].replace("Z", "+00:00"))
    assert at - created == timedelta(days=200)
    assert users["ds-synth-dev"]["access_keys"] == []
