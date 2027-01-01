"""Request and response models of the cloud accounts API (docs/product/features/
aws-scanner-v1.md, "API"). Access keys appear as their last 4 characters only; no secret,
session token or full key id can be carried by any of these."""

import re
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.cloud.mapping import validate_regions

_ACCOUNT_ID = re.compile(r"^\d{12}$")


class CloudAccountCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["aws"] = "aws"
    account_id: str
    name: str = Field(min_length=1, max_length=200)

    @field_validator("account_id")
    @classmethod
    def _account_id(cls, v: str) -> str:
        v = v.strip().replace("-", "")
        if not _ACCOUNT_ID.match(v):
            raise ValueError("account_id must be the 12-digit AWS account ID")
        return v

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v


class CloudAccountUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role_arn: str | None = Field(default=None, max_length=2048)
    name: str | None = Field(default=None, min_length=1, max_length=200)
    regions: list[str] | None = None
    scan_schedule: Literal["off", "daily", "weekly"] | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v

    @field_validator("regions")
    @classmethod
    def _regions(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else validate_regions(v)


class ScanJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    cloud_account_id: uuid.UUID
    status: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    progress: dict[str, Any] | None
    summary: dict[str, Any] | None
    error: str | None
    trigger: str = "manual"  # "manual" | "schedule"
    # {new_findings, resolved_findings, new_assets, missing_assets}; None until it finished.
    diff: dict[str, Any] | None = None


class CloudAccountSetup(BaseModel):
    role_name: str
    trust_policy: dict[str, Any]
    permissions_policy: dict[str, Any]
    cloudformation_yaml: str


class CloudAccountOut(BaseModel):
    id: uuid.UUID
    provider: str
    account_id: str
    name: str
    role_arn: str | None
    external_id: str
    status: str
    regions: list[str] = Field(default_factory=list)
    last_verified_at: datetime | None
    last_verify_error: str | None
    coverage: list[dict[str, Any]] | None
    created_at: datetime
    last_scan: ScanJobOut | None
    setup: CloudAccountSetup
    scan_schedule: str = "daily"  # "off" | "daily" | "weekly"
    next_scan_at: datetime | None = None
    # The permissions policy version the role has, judged from the coverage (1 or 2). The
    # setup texts are always the newest version.
    policy_version: int = 1


class SeverityCounts(BaseModel):
    high: int = 0
    medium: int = 0
    low: int = 0


class BucketReach(BaseModel):
    accessor_id: uuid.UUID
    name: str
    type: str
    can_read: bool
    can_write: bool
    conditional: bool
    # Wave 2 (effective access). For an edge from a v1 scan: principal_kind from the type,
    # via ["identity_policy"], decision from conditional, confidence "inferred".
    principal_kind: str = "user"  # user | role | anyone | external_account | aws_service
    principal_arn: str | None = None
    via: list[str] = Field(default_factory=list)
    decision: str = "allowed"  # allowed | conditional
    confidence: str = "inferred"  # effective | inferred
    limits: dict[str, str] = Field(default_factory=dict)


class BucketOut(BaseModel):
    id: uuid.UUID
    name: str
    arn: str
    region: str | None
    attributes: dict[str, Any] | None
    open_findings: SeverityCounts
    reachable_by: list[BucketReach] = Field(default_factory=list)


class ResourceOut(BaseModel):
    """An RDS instance, KMS key or CloudTrail trail (inventory schema 2)."""

    id: uuid.UUID
    name: str
    arn: str
    region: str | None
    attributes: dict[str, Any] | None
    open_findings: SeverityCounts


class IdentityOut(BaseModel):
    id: uuid.UUID
    name: str
    arn: str
    type: str
    attributes: dict[str, Any] | None
    open_findings: SeverityCounts
    can_reach_buckets: int


class CloudFindingOut(BaseModel):
    id: uuid.UUID
    rule_id: str
    title: str
    severity: str
    status: str
    subject_arn: str
    details: dict[str, Any] | None
    fix: str
    first_seen_at: datetime
    last_seen_at: datetime
    # The state of the finding's fix (app.remediation), None when nobody started one.
    remediation_state: (
        Literal["open", "in_progress", "fixed_pending_verify", "verified", "dismissed"] | None
    ) = None


class InventoryCounts(BaseModel):
    buckets: int
    identities: int
    findings: SeverityCounts
    databases: int = 0
    keys: int = 0
    trails: int = 0


class CloudInventory(BaseModel):
    buckets: list[BucketOut]
    identities: list[IdentityOut]
    findings: list[CloudFindingOut]
    counts: InventoryCounts
    databases: list[ResourceOut] = Field(default_factory=list)
    keys: list[ResourceOut] = Field(default_factory=list)
    trails: list[ResourceOut] = Field(default_factory=list)


class AccessRowOut(BaseModel):
    """One principal's effective access to one bucket (GET .../access?bucket_arn=): the
    contract's reach row plus the accessor it is stored on."""

    accessor_id: uuid.UUID
    name: str
    principal_arn: str
    principal_kind: str
    bucket_arn: str
    can_read: bool
    can_write: bool
    decision: str
    via: list[str]
    policy_keys: list[str]
    limits: dict[str, str]
    confidence: str
