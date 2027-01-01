"""AWS scanner library (pure Python on boto3, no database access).

Entry points: assume(role_arn, external_id) runs STS AssumeRole with the external ID;
verify(session, expected_account_id) checks the account and builds the coverage report;
scan(session, account_id, *, regions=None) returns the inventory dict (schema_version 2;
pass schema_version=1 for the version 1 shape). The setup texts come from
app.cloud.aws.templates: trust_policy, permissions_policy, cloudformation_yaml (each takes a
policy `version`, default 2); permissions.policy_version(coverage) says which one a role has.
"""

from app.cloud.aws.common import SCANNER_VERSION, SCANNER_VERSIONS, SCHEMA_VERSION
from app.cloud.aws.inventory import scan
from app.cloud.aws.permissions import policy_version
from app.cloud.aws.reach import Reach, bucket_reach
from app.cloud.aws.session import (
    AccountMismatchError,
    AwsAccessError,
    VerifyResult,
    assume,
    verify,
)

__all__ = [
    "SCANNER_VERSION",
    "SCANNER_VERSIONS",
    "SCHEMA_VERSION",
    "AccountMismatchError",
    "AwsAccessError",
    "Reach",
    "VerifyResult",
    "assume",
    "bucket_reach",
    "policy_version",
    "scan",
    "verify",
]
