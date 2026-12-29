"""Tables behind device uploads (migration 0003).

DeviceUploadBatch: one row per accepted findings upload, so a resent batch is a no-op.
DeviceTokenUse: every device token id (jti) the server has accepted, until shortly after the
token expires, so a captured token cannot be replayed.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import ForeignKey, ForeignKeyConstraint, Index, String, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class DeviceUploadBatch(Base):
    __tablename__ = "device_upload_batches"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "device_id", "batch_id", name="uq_device_upload_batches_device_batch"
        ),
        ForeignKeyConstraint(
            ["organization_id", "device_id"],
            ["devices.organization_id", "devices.id"],
            name="fk_device_upload_batches_device",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    device_id: Mapped[uuid.UUID]
    batch_id: Mapped[uuid.UUID]
    scan_started_at: Mapped[datetime]
    scan_finished_at: Mapped[datetime]
    complete: Mapped[bool]
    counts: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    received_at: Mapped[datetime] = mapped_column(server_default=text("now()"))


class DeviceTokenUse(Base):
    __tablename__ = "device_token_uses"
    __table_args__ = (Index("ix_device_token_uses_org_expires", "organization_id", "expires_at"),)

    credential_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("device_credentials.id"), primary_key=True
    )
    jti: Mapped[str] = mapped_column(String(128), primary_key=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime] = mapped_column(server_default=text("now()"))
