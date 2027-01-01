"""policy_v1.json, role_v1.yaml and the setup helpers: read-only, complete, and in step
with every call the scanner makes."""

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
    required_actions,
)
from tests.unit.cloud.synthetic import load_build_account, record_calls

PRINCIPAL = "arn:aws:iam::999988887777:role/DataShieldScanner"
EXTERNAL_ID = "ds-0123456789abcdef0123456789abcdef"
READ_ONLY = re.compile(r"^(s3|iam):(List|Get)[A-Za-z]+$")


def policy_actions(doc: dict) -> set[str]:
    out = set()
    for st in doc["Statement"]:
        assert st["Effect"] == "Allow"
        assert st["Resource"] == "*"
        assert "NotAction" not in st and "NotResource" not in st
        out.update(st["Action"])
    return out


def test_policy_is_read_only():
    actions = policy_actions(templates.permissions_policy())
    assert actions
    for action in actions:
        assert "*" not in action and "?" not in action, action
        assert READ_ONLY.match(action) or action == "iam:GenerateCredentialReport", action


def test_policy_grants_exactly_the_permission_list():
    assert sorted(policy_actions(templates.permissions_policy())) == required_actions()
    assert len({p.action for p in PERMISSIONS}) == len(PERMISSIONS)


def test_every_call_the_scanner_makes_is_in_the_policy():
    build = load_build_account()
    with build.synthetic_account() as session:
        calls = record_calls(session)
        inventory = scan(session, build.ACCOUNT_ID)
        verify(session, build.ACCOUNT_ID)
    granted = policy_actions(templates.permissions_policy())
    assert inventory["partial"] is False
    made = set(calls) - UNPERMISSIONED_OPERATIONS
    assert made, "no calls recorded"
    for op in sorted(made):
        assert op in ACTION_FOR_OPERATION, f"{op} has no IAM action in permissions.py"
        assert ACTION_FOR_OPERATION[op] in granted, f"{op} needs {ACTION_FOR_OPERATION[op]}"
    # and nothing that writes, or reads object contents
    for op in made:
        name = op.split(":", 1)[1]
        assert name.startswith(("List", "Get")) or name == "GenerateCredentialReport", op
        assert name not in ("GetObject", "ListObjectsV2", "ListObjects"), op


def test_role_template_matches_the_policy_and_requires_external_id():
    raw = resources.files("app.cloud.aws").joinpath("role_v1.yaml").read_text()
    doc = yaml.safe_load(raw)
    role = doc["Resources"]["DataShieldReadOnlyRole"]["Properties"]
    assert role["RoleName"] == templates.ROLE_NAME == "DataShieldReadOnly"
    assert role["Policies"][0]["PolicyDocument"] == templates.permissions_policy()
    (trust,) = role["AssumeRolePolicyDocument"]["Statement"]
    assert trust["Principal"] == {"AWS": {"Ref": "DataShieldPrincipalArn"}}
    assert trust["Condition"] == {"StringEquals": {"sts:ExternalId": {"Ref": "ExternalId"}}}
    assert trust["Action"] == "sts:AssumeRole"
    assert set(doc["Parameters"]) == {"DataShieldPrincipalArn", "ExternalId"}


def test_cloudformation_yaml_fills_the_parameters():
    text = templates.cloudformation_yaml(PRINCIPAL, EXTERNAL_ID)
    doc = yaml.safe_load(text)
    assert doc["Parameters"]["DataShieldPrincipalArn"]["Default"] == PRINCIPAL
    assert doc["Parameters"]["ExternalId"]["Default"] == EXTERNAL_ID
    for name in ("DataShieldPrincipalArn", "ExternalId"):
        param = doc["Parameters"][name]
        assert re.match(param["AllowedPattern"], param["Default"])
    assert (
        doc["Resources"]["DataShieldReadOnlyRole"]["Properties"]["Policies"][0]["PolicyDocument"]
        == templates.permissions_policy()
    )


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
