"""AWS scanner library (pure Python on boto3, no database access).

Entry points: assume(role_arn, external_id) runs STS AssumeRole with the external ID;
verify(session, expected_account_id) checks the account and builds the coverage report;
scan(session, account_id) returns the inventory dict (schema_version 1). The setup texts
come from app.cloud.aws.templates: trust_policy, permissions_policy, cloudformation_yaml.
"""

from app.cloud.aws.common import SCANNER_VERSION, SCHEMA_VERSION
from app.cloud.aws.inventory import scan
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
    "SCHEMA_VERSION",
    "AccountMismatchError",
    "AwsAccessError",
    "Reach",
    "VerifyResult",
    "assume",
    "bucket_reach",
    "scan",
    "verify",
]
