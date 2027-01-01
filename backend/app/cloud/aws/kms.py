"""KMS collector: the keys of every scanned region with their aliases, state, rotation and
key policy. Key material is never touched; only metadata and the policy document.

Customer managed keys get a rotation check and their key policy. AWS managed keys are
listed with `manager: "AWS"`, `rotation_enabled: None` and `policy: None` (AWS rotates
them and owns their policy). Expected answers that mean "no rotation for this kind of key"
(asymmetric, HMAC or imported keys, keys pending deletion) leave `rotation_enabled` None
without an error. Any refusal is recorded on the key (`errors`) and makes the scan partial.

`resolve_key_arn` turns the key a bucket's encryption rule names (key ARN, key ID, alias
name or alias ARN, or nothing for the AWS managed aws/s3 key) into a key ARN.
"""

from __future__ import annotations

from typing import Any

import boto3

from app.cloud.aws.common import BOTO_CONFIG, Recorder, call, paginate, policy_document

NO_ROTATION_CODES = frozenset(
    {"UnsupportedOperationException", "KMSInvalidStateException", "NotFoundException"}
)
S3_MANAGED_ALIAS = "alias/aws/s3"


class KmsResult:
    """Keys, plus every alias seen (region, alias name) -> key ID, including aliases of AWS
    managed keys that ListKeys may not show yet."""

    def __init__(self) -> None:
        self.keys: list[dict[str, Any]] | None = []
        self.aliases: dict[tuple[str, str], str] = {}


def _key(client: Any, rec: Recorder, raw: dict[str, Any], region: str, aliases: list[str]):
    arn = raw.get("KeyArn")
    errors: list[dict[str, str]] = []
    key: dict[str, Any] = {
        "arn": arn,
        "id": raw.get("KeyId"),
        "region": region,
        "manager": None,
        "state": None,
        "rotation_enabled": None,
        "aliases": sorted(aliases),
        "policy": None,
        "errors": errors,
    }
    resp, _, err = call(
        rec, "kms:DescribeKey", client.describe_key, resource=arn, KeyId=raw["KeyId"]
    )
    if err:
        errors.append(err)
        return key
    meta = resp.get("KeyMetadata", {})
    key["manager"] = meta.get("KeyManager")
    key["state"] = meta.get("KeyState")
    key["arn"] = meta.get("Arn") or arn
    if key["manager"] != "CUSTOMER":
        return key
    resp, _, err = call(
        rec,
        "kms:GetKeyRotationStatus",
        client.get_key_rotation_status,
        absent=NO_ROTATION_CODES,
        resource=key["arn"],
        KeyId=raw["KeyId"],
    )
    if err:
        errors.append(err)
    elif resp is not None:
        key["rotation_enabled"] = bool(resp.get("KeyRotationEnabled"))
    resp, _, err = call(
        rec,
        "kms:GetKeyPolicy",
        client.get_key_policy,
        resource=key["arn"],
        KeyId=raw["KeyId"],
        PolicyName="default",
    )
    if err:
        errors.append(err)
    else:
        try:
            key["policy"] = policy_document(resp.get("Policy"))
        except ValueError:
            key["policy"] = None
    return key


def collect_kms(session: boto3.Session, regions: list[str] | None, rec: Recorder) -> KmsResult:
    result = KmsResult()
    if regions is None:
        result.keys = None
        return result
    keys: list[dict[str, Any]] = []
    failed = 0
    for region in regions:
        client = session.client("kms", region_name=region, config=BOTO_CONFIG)
        alias_items, _ = paginate(
            rec,
            client,
            "list_aliases",
            "kms:ListAliases",
            "Aliases",
            resource=f"region/{region}",
        )
        by_key: dict[str, list[str]] = {}
        for a in alias_items:
            target, name = a.get("TargetKeyId"), a.get("AliasName")
            if target and name:
                by_key.setdefault(target, []).append(name)
                result.aliases[(region, name)] = target
        raw_keys, err = paginate(
            rec, client, "list_keys", "kms:ListKeys", "Keys", resource=f"region/{region}"
        )
        if err:
            failed += 1
        for raw in raw_keys:
            keys.append(_key(client, rec, raw, region, by_key.get(raw["KeyId"], [])))
    if regions and failed == len(regions) and not keys:
        result.keys = None
    else:
        result.keys = sorted(keys, key=lambda k: (k["region"], k["arn"] or ""))
    return result


def resolve_key_arn(
    key_ref: str | None,
    region: str | None,
    account_id: str,
    aliases: dict[tuple[str, str], str],
) -> str | None:
    """The key ARN for a key reference in `region`, or None when it cannot be resolved."""
    if not region:
        return None
    ref = key_ref or S3_MANAGED_ALIAS
    if ref.startswith("arn:") and ":key/" in ref:
        return ref
    if ref.startswith("arn:") and ":alias/" in ref:
        parts = ref.split(":", 5)
        if len(parts) < 6 or parts[4] != account_id:
            return None  # an alias in another account: not ours to resolve
        region, ref = parts[3], parts[5]
    if ref.startswith("alias/"):
        target = aliases.get((region, ref))
        if not target:
            return None
        ref = target
    return f"arn:aws:kms:{region}:{account_id}:key/{ref}"
