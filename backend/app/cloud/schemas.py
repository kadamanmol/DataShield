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


class BucketOut(BaseModel):
    id: uuid.UUID
    name: str
    arn: str
    region: str | None
    attributes: dict[str, Any] | None
    open_findings: SeverityCounts
    reachable_by: list[BucketReach] = Field(default_factory=list)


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


class InventoryCounts(BaseModel):
    buckets: int
    identities: int
    findings: SeverityCounts


class CloudInventory(BaseModel):
    buckets: list[BucketOut]
    identities: list[IdentityOut]
    findings: list[CloudFindingOut]
    counts: InventoryCounts
