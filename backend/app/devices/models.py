"""Devices that run a DataShield collector, and how they enroll and authenticate.

Tenant-owned: every table has organization_id, forced RLS and tenant-scoped foreign keys
(organization_id, id), so a row can never point at another tenant's device.
"""

import uuid
from datetime import datetime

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


class Device(Base):
    __tablename__ = "devices"
    __table_args__ = (
        UniqueConstraint("organization_id", "id", name="uq_devices_org_id"),
        CheckConstraint("platform IN ('macos','windows','linux')", name="platform_valid"),
        CheckConstraint("status IN ('active','revoked')", name="status_valid"),
        Index("ix_devices_organization_id", "organization_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    name: Mapped[str] = mapped_column(String(200))
    platform: Mapped[str] = mapped_column(String(20))
    os_version: Mapped[str | None] = mapped_column(String(100))
    agent_version: Mapped[str | None] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(
        String(20), default="active", server_default=text("'active'")
    )
    enrolled_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    enrolled_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_seen_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]


class DeviceEnrollmentToken(Base):
    """One-time token an admin issues. Only the SHA-256 of the token is stored."""

    __tablename__ = "device_enrollment_tokens"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_device_enrollment_tokens_token_hash"),
        ForeignKeyConstraint(
            ["organization_id", "used_by_device_id"],
            ["devices.organization_id", "devices.id"],
            name="fk_device_enrollment_tokens_used_by_device",
        ),
        Index("ix_device_enrollment_tokens_organization_id", "organization_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    token_hash: Mapped[str] = mapped_column(String(64))
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]
    used_by_device_id: Mapped[uuid.UUID | None]


class DeviceCredential(Base):
    """A device's public key. The private key never leaves the device."""

    __tablename__ = "device_credentials"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "device_id"],
            ["devices.organization_id", "devices.id"],
            name="fk_device_credentials_device",
        ),
        CheckConstraint("algorithm IN ('EdDSA')", name="algorithm_valid"),
        Index("ix_device_credentials_organization_id", "organization_id"),
        Index("ix_device_credentials_device_id", "device_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    device_id: Mapped[uuid.UUID]
    algorithm: Mapped[str] = mapped_column(
        String(20), default="EdDSA", server_default=text("'EdDSA'")
    )
    public_key: Mapped[str] = mapped_column(Text)  # base64 of the raw 32-byte Ed25519 key
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    revoked_at: Mapped[datetime | None]
