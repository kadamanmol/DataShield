"""The shared exposure model: assets, accessors, access edges and findings.

Source-agnostic by design: the device track fills it first, cloud collectors reuse the same
tables later. Nothing here assumes a laptop, a file path or AWS.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base

SOURCE_KINDS = "('device','cloud_account')"


class Asset(Base):
    """A piece of data from any source: a folder or file now, a bucket or object later.

    external_key is the stable identity (device files: SHA-256 of device id + normalised path;
    cloud: ARN). display_path holds the real path for individual installs and stays NULL when a
    deployment chooses hashed paths.
    """

    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("organization_id", "id", name="uq_assets_org_id"),
        UniqueConstraint("organization_id", "external_key", name="uq_assets_org_external_key"),
        ForeignKeyConstraint(
            ["organization_id", "parent_asset_id"],
            ["assets.organization_id", "assets.id"],
            name="fk_assets_parent",
        ),
        CheckConstraint(f"source_kind IN {SOURCE_KINDS}", name="source_kind_valid"),
        CheckConstraint(
            "state IN ('active','not_observed','missing','retired')", name="state_valid"
        ),
        Index("ix_assets_org_source", "organization_id", "source_kind", "source_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    source_kind: Mapped[str] = mapped_column(String(20))
    source_id: Mapped[uuid.UUID]
    asset_type: Mapped[str] = mapped_column(String(30))
    external_key: Mapped[str] = mapped_column(String(255))
    display_path: Mapped[str | None] = mapped_column(Text)
    parent_asset_id: Mapped[uuid.UUID | None]
    state: Mapped[str] = mapped_column(
        String(20), default="active", server_default=text("'active'")
    )
    # Source facts shown on the page (cloud buckets: region, encryption, public flags, tags).
    # NULL for device folders and files (migration 0005).
    attributes: Mapped[dict[str, Any] | None]
    first_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Accessor(Base):
    """Anything that can reach data: an AI tool or MCP server now; a role or person later."""

    __tablename__ = "accessors"
    __table_args__ = (
        UniqueConstraint("organization_id", "id", name="uq_accessors_org_id"),
        UniqueConstraint("organization_id", "external_key", name="uq_accessors_org_external_key"),
        CheckConstraint(f"source_kind IN {SOURCE_KINDS}", name="source_kind_valid"),
        Index("ix_accessors_org_source", "organization_id", "source_kind", "source_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    accessor_type: Mapped[str] = mapped_column(String(30))
    source_kind: Mapped[str] = mapped_column(String(20))
    source_id: Mapped[uuid.UUID]
    name: Mapped[str] = mapped_column(String(200))
    product: Mapped[str | None] = mapped_column(String(100))
    version: Mapped[str | None] = mapped_column(String(50))
    external_key: Mapped[str] = mapped_column(String(255))
    # Can it send data off the device (network-capable)? None = unknown (older rows, non-device).
    can_send_out: Mapped[bool | None]
    # Source facts shown on the page (IAM identities: MFA, password, keys by last 4 only, last
    # use, trust summary, policy names, admin flag). NULL for device tools (migration 0005).
    attributes: Mapped[dict[str, Any] | None]
    first_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())


class AccessEdge(Base):
    """Accessor -> asset, with where the claim came from and how sure we are."""

    __tablename__ = "access_edges"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "accessor_id",
            "asset_id",
            "evidence_kind",
            name="uq_access_edges_org_accessor_asset_kind",
        ),
        ForeignKeyConstraint(
            ["organization_id", "accessor_id"],
            ["accessors.organization_id", "accessors.id"],
            name="fk_access_edges_accessor",
        ),
        ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            name="fk_access_edges_asset",
        ),
        CheckConstraint(
            "confidence IN ('observed','effective','inferred')", name="confidence_valid"
        ),
        Index("ix_access_edges_org_asset", "organization_id", "asset_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    accessor_id: Mapped[uuid.UUID]
    asset_id: Mapped[uuid.UUID]
    can_read: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    can_write: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    can_send_out: Mapped[bool | None]  # NULL = unknown, never silently "no"
    evidence_kind: Mapped[str] = mapped_column(String(30))
    evidence: Mapped[dict[str, Any]] = mapped_column(
        default=dict, server_default=text("'{}'::jsonb")
    )
    confidence: Mapped[str] = mapped_column(String(20))
    first_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    resolved_at: Mapped[datetime | None]  # NULL = currently observed (migration 0003)


class Finding(Base):
    """A scored, explainable problem. details never holds a secret value, only its type and a
    fingerprint."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("organization_id", "dedup_key", name="uq_findings_org_dedup_key"),
        # Tenant-scoped key for remediations (migration 0008).
        UniqueConstraint("organization_id", "id", name="uq_findings_org_id"),
        ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            name="fk_findings_asset",
        ),
        ForeignKeyConstraint(
            ["organization_id", "accessor_id"],
            ["accessors.organization_id", "accessors.id"],
            name="fk_findings_accessor",
        ),
        CheckConstraint("severity IN ('low','medium','high','critical')", name="severity_valid"),
        CheckConstraint("status IN ('open','resolved','suppressed')", name="status_valid"),
        Index("ix_findings_org_status_severity", "organization_id", "status", "severity"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    rule_id: Mapped[str] = mapped_column(String(64))
    rule_version: Mapped[str] = mapped_column(String(20))
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(20), default="open", server_default=text("'open'"))
    asset_id: Mapped[uuid.UUID | None]
    accessor_id: Mapped[uuid.UUID | None]
    details: Mapped[dict[str, Any]] = mapped_column(
        default=dict, server_default=text("'{}'::jsonb")
    )
    dedup_key: Mapped[str] = mapped_column(String(128))
    first_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    resolved_at: Mapped[datetime | None]
