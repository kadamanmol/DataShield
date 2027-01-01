"""S3 collector: account-level public access block and the configuration of every bucket.
No object is listed or read.

Expected "absent" answers are observations, not failures:
  NoSuchPublicAccessBlockConfiguration  -> all four settings False (nothing blocked)
  NoSuchBucketPolicy                    -> policy_is_public False
  ServerSideEncryptionConfigurationNotFoundError -> encryption {"algorithm": None, ...}
  NoSuchTagSet                          -> tags {}
Any other refusal (AccessDenied on one bucket, say) leaves that value None, is recorded in
the bucket's `errors` and makes the scan partial; the other buckets are still scanned.

Schema version 2 adds, per bucket, `policy` (the bucket policy document; None when the
bucket has none; the key is left out when it could not be read) and `kms_key_arn` (the
SSE-KMS key as written in the encryption rule; inventory.scan turns it into a key ARN).
Version 2 therefore always calls GetBucketPolicy; version 1 only as a fallback.
"""

from __future__ import annotations

import json
from typing import Any

import boto3

from app.cloud.aws.common import BOTO_CONFIG, Recorder, call, iso, paginate

GLOBAL_REGION = "us-east-1"
PUBLIC_GROUPS = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)
PAB_FIELDS = (
    ("BlockPublicAcls", "block_public_acls"),
    ("IgnorePublicAcls", "ignore_public_acls"),
    ("BlockPublicPolicy", "block_public_policy"),
    ("RestrictPublicBuckets", "restrict_public_buckets"),
)
NOT_CONFIGURED_PAB = {name: False for _, name in PAB_FIELDS}


class _Clients:
    """One S3 client per region (calls to a bucket go to the bucket's own region)."""

    def __init__(self, session: boto3.Session) -> None:
        self._session = session
        self._clients: dict[str, Any] = {}

    def get(self, region: str | None = None) -> Any:
        region = region or GLOBAL_REGION
        if region not in self._clients:
            self._clients[region] = self._session.client(
                "s3", region_name=region, config=BOTO_CONFIG
            )
        return self._clients[region]


def _pab(config: dict[str, Any]) -> dict[str, bool]:
    return {name: bool(config.get(key, False)) for key, name in PAB_FIELDS}


def account_public_access_block(
    session: boto3.Session, account_id: str, rec: Recorder
) -> dict[str, bool] | None:
    client = session.client("s3control", region_name=GLOBAL_REGION, config=BOTO_CONFIG)
    resp, absent, err = call(
        rec,
        "s3control:GetPublicAccessBlock",
        client.get_public_access_block,
        absent={"NoSuchPublicAccessBlockConfiguration"},
        resource=f"account/{account_id}",
        AccountId=account_id,
    )
    if err:
        return None
    if absent:
        return dict(NOT_CONFIGURED_PAB)
    return _pab(resp.get("PublicAccessBlockConfiguration", {}))


def region_from_location(constraint: str | None) -> str:
    if not constraint:
        return GLOBAL_REGION
    if constraint == "EU":
        return "eu-west-1"
    return constraint


def policy_looks_public(doc: dict | None) -> bool | None:
    """Fallback when GetBucketPolicyStatus is unavailable: an Allow statement whose
    principal is everyone and that has no Condition. Coarser than AWS's own evaluation."""
    if doc is None:
        return None
    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if st.get("Effect") != "Allow" or st.get("Condition"):
            continue
        principal = st.get("Principal")
        if principal == "*":
            return True
        if isinstance(principal, dict):
            aws = principal.get("AWS")
            values = aws if isinstance(aws, list) else [aws]
            if "*" in values:
                return True
    return False


KMS_ALGORITHMS = ("aws:kms", "aws:kms:dsse")


def _parse_policy(text: str | None) -> dict | None:
    try:
        doc = json.loads(text or "")
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def collect_bucket(
    clients: _Clients, raw: dict[str, Any], rec: Recorder, version: int = 1
) -> dict[str, Any]:
    name = raw["Name"]
    arn = f"arn:aws:s3:::{name}"
    errors: list[dict[str, str]] = []

    def run(op: str, fn_name: str, client: Any, absent: set[str] | None = None):
        resp, absent_code, err = call(
            rec, f"s3:{op}", getattr(client, fn_name), absent=absent or set(),
            resource=arn, Bucket=name,
        )  # fmt: skip
        if err:
            errors.append(err)
        return resp, absent_code, err

    region = raw.get("BucketRegion")
    if not region:
        resp, _, err = run("GetBucketLocation", "get_bucket_location", clients.get())
        region = None if err else region_from_location(resp.get("LocationConstraint"))
    client = clients.get(region)

    resp, absent, err = run(
        "GetPublicAccessBlock",
        "get_public_access_block",
        client,
        {"NoSuchPublicAccessBlockConfiguration"},
    )
    if err:
        pab = None
    elif absent:
        pab = dict(NOT_CONFIGURED_PAB)
    else:
        pab = _pab(resp.get("PublicAccessBlockConfiguration", {}))

    policy_is_public: bool | None
    status_resp, status_absent, status_err = run(
        "GetBucketPolicyStatus", "get_bucket_policy_status", client, {"NoSuchBucketPolicy"}
    )
    policy: dict[str, Any] = {}  # version 2: {"policy": doc or None}, empty when unreadable
    if version >= 2 or status_err:
        resp, absent, err = run(
            "GetBucketPolicy", "get_bucket_policy", client, {"NoSuchBucketPolicy"}
        )
        if absent:
            policy["policy"] = None
        elif not err:
            doc = _parse_policy(resp.get("Policy"))
            if doc is not None:
                policy["policy"] = doc
    if status_absent:
        policy_is_public = False
    elif not status_err:
        policy_is_public = bool(status_resp.get("PolicyStatus", {}).get("IsPublic", False))
    elif "policy" in policy:
        policy_is_public = policy_looks_public(policy["policy"]) if policy["policy"] else False
    else:
        policy_is_public = None

    resp, _, err = run("GetBucketAcl", "get_bucket_acl", client)
    acl_public = (
        None
        if err
        else any(g.get("Grantee", {}).get("URI") in PUBLIC_GROUPS for g in resp.get("Grants", []))
    )

    resp, absent, err = run(
        "GetBucketEncryption",
        "get_bucket_encryption",
        client,
        {"ServerSideEncryptionConfigurationNotFoundError"},
    )
    encryption: dict[str, Any] | None
    if err:
        encryption = None
    elif absent:
        encryption = {"algorithm": None, "kms_key_id": None}
    else:
        rules = resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        default = rules[0].get("ApplyServerSideEncryptionByDefault", {}) if rules else {}
        encryption = {
            "algorithm": default.get("SSEAlgorithm"),
            "kms_key_id": default.get("KMSMasterKeyID"),
        }

    resp, _, err = run("GetBucketVersioning", "get_bucket_versioning", client)
    versioning = None if err else resp.get("Status", "Disabled")  # never enabled -> no Status

    resp, _, err = run("GetBucketLogging", "get_bucket_logging", client)
    logging_enabled = None if err else "LoggingEnabled" in resp

    resp, absent, err = run("GetBucketTagging", "get_bucket_tagging", client, {"NoSuchTagSet"})
    if err:
        tags = None
    elif absent:
        tags = {}
    else:
        tags = {t["Key"]: t["Value"] for t in resp.get("TagSet", [])}

    bucket: dict[str, Any] = {
        "name": name,
        "arn": arn,
        "region": region,
        "created_at": iso(raw.get("CreationDate")),
        "public_access_block": pab,
        "policy_is_public": policy_is_public,
        "acl_public": acl_public,
        "encryption": encryption,
        "versioning": versioning,
        "logging_enabled": logging_enabled,
        "tags": tags,
        "errors": errors,
    }
    if version >= 2:
        bucket.update(policy)
        kms = encryption and encryption["algorithm"] in KMS_ALGORITHMS
        # The key as the encryption rule names it (ARN, key ID or alias; None = the AWS
        # managed aws/s3 key); inventory.scan resolves it to a key ARN.
        bucket["kms_key_arn"] = encryption["kms_key_id"] if kms else None  # type: ignore[index]
    return bucket


def collect_buckets(
    session: boto3.Session, rec: Recorder, version: int = 1
) -> list[dict[str, Any]] | None:
    """Every bucket's configuration (schema `version`), or None when the bucket list itself
    is refused."""
    clients = _Clients(session)
    raw, err = paginate(rec, clients.get(), "list_buckets", "s3:ListBuckets", "Buckets")
    if err and not raw:
        return None
    return [collect_bucket(clients, b, rec, version) for b in sorted(raw, key=lambda b: b["Name"])]
