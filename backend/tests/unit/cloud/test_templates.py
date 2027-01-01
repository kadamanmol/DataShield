"""policy_v1.json / policy_v2.json, role_v1.yaml / role_v2.yaml and the setup helpers:
read-only, complete, and in step with every call the scanner makes."""

import json
import re
from importlib import resources

import pytest
import yaml

from app.cloud.aws import scan, templates, verify
from app.cloud.aws.permissions import (
    ACTION_FOR_OPERATION,
    PERMISSIONS,
    UNPERMISSIONED_OPERATIONS,
    permissions,
    policy_version,
    required_actions,
)
from tests.unit.cloud.synthetic import load_build_account, record_calls

PRINCIPAL = "arn:aws:iam::999988887777:role/DataShieldScanner"
EXTERNAL_ID = "ds-0123456789abcdef0123456789abcdef"
READ_ONLY = {
    1: re.compile(r"^(s3|iam):(List|Get)[A-Za-z]+$"),
    2: re.compile(r"^(s3|iam|rds|kms|cloudtrail|ec2|organizations):(List|Get|Describe)[A-Za-z]+$"),
}
# The verb that starts an IAM action or API operation name: only these read metadata.
READ_VERBS = {"List", "Get", "Describe"}
# Reads that would reach contents, key material or secrets: never called, never granted.
CONTENT_READS = {"GetObject", "ListObjects", "ListObjectsV2", "GetParametersForImport"}


def is_read_only(name: str) -> bool:
    verb = re.match(r"[A-Z][a-z]+", name)
    if name == "GenerateCredentialReport":
        return True
    return bool(verb) and verb.group() in READ_VERBS and name not in CONTENT_READS


def policy_actions(doc: dict) -> set[str]:
    out = set()
    for st in doc["Statement"]:
        assert st["Effect"] == "Allow"
        assert st["Resource"] == "*"
        assert "NotAction" not in st and "NotResource" not in st
        out.update(st["Action"])
    return out


@pytest.mark.parametrize("version", [1, 2])
def test_policy_is_read_only(version):
    actions = policy_actions(templates.permissions_policy(version))
    assert actions
    for action in actions:
        assert "*" not in action and "?" not in action, action
        assert READ_ONLY[version].match(action) or action == "iam:GenerateCredentialReport", action
        assert is_read_only(action.split(":", 1)[1]), action


@pytest.mark.parametrize("version", [1, 2])
def test_policy_grants_exactly_the_permission_list(version):
    granted = sorted(policy_actions(templates.permissions_policy(version)))
    assert granted == required_actions(version)
    assert len({p.action for p in PERMISSIONS}) == len(PERMISSIONS)


def test_version_2_adds_exactly_the_contract_permissions():
    added = set(required_actions(2)) - set(required_actions(1))
    assert added == {
        "rds:DescribeDBInstances",
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
        "kms:GetKeyPolicy",
        "kms:ListAliases",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors",
        "ec2:DescribeRegions",
        "organizations:DescribeOrganization",
        "organizations:ListPolicies",
        "organizations:DescribePolicy",
        "organizations:ListTargetsForPolicy",
        "organizations:ListParents",
        "iam:GetUser",
    }
    assert set(required_actions(1)) < set(required_actions(2))
    assert required_actions() == required_actions(2)
    with pytest.raises(ValueError):
        permissions(3)


def check_calls(calls, version):
    granted = policy_actions(templates.permissions_policy(version))
    made = set(calls) - UNPERMISSIONED_OPERATIONS
    assert made, "no calls recorded"
    for op in sorted(made):
        assert op in ACTION_FOR_OPERATION, f"{op} has no IAM action in permissions.py"
        assert ACTION_FOR_OPERATION[op] in granted, f"{op} needs {ACTION_FOR_OPERATION[op]}"
    # and nothing that writes, or reads object contents or key material
    for op in made:
        name = op.split(":", 1)[1]
        assert is_read_only(name), op
    return made


def test_every_call_a_version_1_scan_makes_is_in_policy_v1():
    build = load_build_account()
    with build.synthetic_account() as session:
        calls = record_calls(session)
        inventory = scan(session, build.ACCOUNT_ID, schema_version=1)
    assert inventory["partial"] is False
    made = check_calls(calls, 1)
    assert all(op.split(":")[0] in ("s3", "s3control", "iam") for op in made)


def test_every_call_a_version_2_scan_and_verify_make_is_in_policy_v2():
    build = load_build_account()
    with build.synthetic_account(version=2) as session:
        calls = record_calls(session)
        inventory = scan(session, build.ACCOUNT_ID)  # no regions: DescribeRegions is used
        result = verify(session, build.ACCOUNT_ID)
    assert inventory["partial"] is False
    assert result.ok is True, result.missing_permissions
    made = check_calls(calls, 2)
    for service in ("rds", "kms", "cloudtrail", "ec2", "organizations"):
        assert any(op.startswith(f"{service}:") for op in made), service
    assert "iam:GetUser" in made


def test_every_call_a_management_account_scan_makes_is_in_policy_v2():
    build = load_build_account()
    with build.synthetic_account(version=2) as session:
        session.client("organizations").create_organization(FeatureSet="ALL")
        calls = record_calls(session)
        inventory = scan(session, build.ACCOUNT_ID, regions=build.SCAN_REGIONS)
        verify(session, build.ACCOUNT_ID)
    assert inventory["organization"] is not None
    made = check_calls(calls, 2)
    assert {
        "organizations:ListParents",
        "organizations:ListPolicies",
        "organizations:ListTargetsForPolicy",
        "organizations:DescribePolicy",
    } <= made


def test_policy_version_from_coverage():
    build = load_build_account()
    with build.synthetic_account() as session:
        assert policy_version(verify(session, build.ACCOUNT_ID).coverage) == 2
        build.deny_operation(session, "kms", "ListKeys")  # a role still on policy v1
        assert policy_version(verify(session, build.ACCOUNT_ID).coverage) == 1
    v1_report = [{"permission": a, "status": "ok"} for a in required_actions(1)]
    assert policy_version(v1_report) == 1  # a report from before version 2


@pytest.mark.parametrize("version", [1, 2])
def test_role_template_matches_the_policy_and_requires_external_id(version):
    raw = resources.files("app.cloud.aws").joinpath(f"role_v{version}.yaml").read_text()
    doc = yaml.safe_load(raw)
    role = doc["Resources"]["DataShieldReadOnlyRole"]["Properties"]
    assert role["RoleName"] == templates.ROLE_NAME == "DataShieldReadOnly"
    assert role["Policies"][0]["PolicyDocument"] == templates.permissions_policy(version)
    assert role["Policies"][0]["PolicyName"] == f"DataShieldReadOnlyV{version}"
    assert f"policy version {version}" in role["Description"]
    (trust,) = role["AssumeRolePolicyDocument"]["Statement"]
    assert trust["Principal"] == {"AWS": {"Ref": "DataShieldPrincipalArn"}}
    assert trust["Condition"] == {"StringEquals": {"sts:ExternalId": {"Ref": "ExternalId"}}}
    assert trust["Action"] == "sts:AssumeRole"
    assert set(doc["Parameters"]) == {"DataShieldPrincipalArn", "ExternalId"}


@pytest.mark.parametrize("version", [1, 2])
def test_cloudformation_yaml_fills_the_parameters(version):
    text = templates.cloudformation_yaml(PRINCIPAL, EXTERNAL_ID, version)
    doc = yaml.safe_load(text)
    assert doc["Parameters"]["DataShieldPrincipalArn"]["Default"] == PRINCIPAL
    assert doc["Parameters"]["ExternalId"]["Default"] == EXTERNAL_ID
    for name in ("DataShieldPrincipalArn", "ExternalId"):
        param = doc["Parameters"][name]
        assert re.match(param["AllowedPattern"], param["Default"])
    assert doc["Resources"]["DataShieldReadOnlyRole"]["Properties"]["Policies"][0][
        "PolicyDocument"
    ] == templates.permissions_policy(version)


def test_templates_default_to_version_2():
    assert templates.POLICY_VERSION == 2
    assert templates.permissions_policy() == templates.permissions_policy(2)
    assert templates.cloudformation_yaml(PRINCIPAL, EXTERNAL_ID) == templates.cloudformation_yaml(
        PRINCIPAL, EXTERNAL_ID, 2
    )
    assert "DataShieldReadOnlyV2" in templates.cloudformation_yaml(PRINCIPAL, EXTERNAL_ID)
    for bad in (0, 3, "2"):
        with pytest.raises(ValueError):
            templates.permissions_policy(bad)
        with pytest.raises(ValueError):
            templates.cloudformation_yaml(PRINCIPAL, EXTERNAL_ID, bad)


def test_trust_policy():
    doc = templates.trust_policy(PRINCIPAL, EXTERNAL_ID)
    assert doc == {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": PRINCIPAL},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": EXTERNAL_ID}},
            }
        ],
    }
    json.dumps(doc)


@pytest.mark.parametrize(
    ("principal", "external_id"),
    [
        ("not-an-arn", EXTERNAL_ID),
        ("arn:aws:iam::12345:role/x", EXTERNAL_ID),
        (PRINCIPAL, "x"),
        (PRINCIPAL, "ds-abc'\nEvil: true"),
        (PRINCIPAL + "'", EXTERNAL_ID),
    ],
)
def test_templates_reject_bad_input(principal, external_id):
    with pytest.raises(ValueError):
        templates.cloudformation_yaml(principal, external_id)
    with pytest.raises(ValueError):
        templates.trust_policy(principal, external_id)


def test_permissions_policy_is_a_copy():
    templates.permissions_policy()["Statement"].clear()
    assert templates.permissions_policy()["Statement"]
