"""What the Integrations page shows the customer: the role's trust policy, the read-only
permissions policy (policy_v1.json) and a CloudFormation template (role_v1.yaml) with the
DataShield principal and the integration's external ID filled in as parameter defaults."""

from __future__ import annotations

import copy
import json
import re
from functools import cache
from importlib import resources
from typing import Any

ROLE_NAME = "DataShieldReadOnly"
POLICY_VERSION = 1
PRINCIPAL_ARN = re.compile(r"^arn:aws[a-z-]*:(iam|sts)::\d{12}:[A-Za-z0-9+=,.@/_-]+$")
EXTERNAL_ID = re.compile(r"^[A-Za-z0-9+=,.@:/_-]{2,1224}$")
_DEFAULT_LINE = re.compile(r"^(\s*Default: )''(\s*# datashield:(principal_arn|external_id))$", re.M)


def _check(principal_arn: str, external_id: str) -> None:
    # Both values are embedded in YAML and JSON: the patterns exclude quotes and newlines.
    if not PRINCIPAL_ARN.match(principal_arn or ""):
        raise ValueError("principal_arn is not an IAM or STS ARN")
    if not EXTERNAL_ID.match(external_id or ""):
        raise ValueError("external_id is not valid")


@cache
def _text(name: str) -> str:
    return resources.files("app.cloud.aws").joinpath(name).read_text(encoding="utf-8")


def trust_policy(principal_arn: str, external_id: str) -> dict[str, Any]:
    _check(principal_arn, external_id)
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": principal_arn},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
            }
        ],
    }


def permissions_policy() -> dict[str, Any]:
    return copy.deepcopy(json.loads(_text(f"policy_v{POLICY_VERSION}.json")))


def cloudformation_yaml(principal_arn: str, external_id: str) -> str:
    _check(principal_arn, external_id)
    values = {"principal_arn": principal_arn, "external_id": external_id}
    text, n = _DEFAULT_LINE.subn(
        lambda m: f"{m.group(1)}'{values[m.group(3)]}'{m.group(2)}",
        _text(f"role_v{POLICY_VERSION}.yaml"),
    )
    if n != 2:
        raise RuntimeError("role template is missing its DataShield parameter defaults")
    return text
