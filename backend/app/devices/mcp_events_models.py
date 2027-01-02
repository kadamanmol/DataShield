"""mcp_events (migration 0007): what the Mac agent's local MCP proxy saw, one row per event.

An event names the tool, the MCP server and the MCP tool a `tools/call` went to, the direction,
what the proxy did, and which secret rules matched how often. Never argument or result text.

The id comes from the agent, so a resent event is ignored: the primary key is
(organization_id, id), which also keeps one tenant's ids from colliding with another's.
Tenant-owned like every other table (forced RLS). The app role can't change or delete events;
they are deleted MCP_EVENTS_RETENTION_DAYS after received_at, only through the
delete_old_mcp_events() database function (migration 0011, app.devices.mcp_events_retention).
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    PrimaryKeyConstraint,
    String,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class McpEvent(Base):
    __tablename__ = "mcp_events"
    __table_args__ = (
        PrimaryKeyConstraint("organization_id", "id", name="pk_mcp_events"),
        ForeignKeyConstraint(
            ["organization_id", "device_id"],
            ["devices.organization_id", "devices.id"],
            name="fk_mcp_events_device",
        ),
        ForeignKeyConstraint(
            ["organization_id", "accessor_id"],
            ["accessors.organization_id", "accessors.id"],
            name="fk_mcp_events_accessor",
        ),
        CheckConstraint("direction IN ('to_server','from_server')", name="direction_valid"),
        CheckConstraint(
            "action IN ('logged','redacted','blocked','too_large')", name="action_valid"
        ),
        Index("ix_mcp_events_org_device_at", "organization_id", "device_id", "at"),
        Index("ix_mcp_events_org_accessor_at", "organization_id", "accessor_id", "at"),
        Index("ix_mcp_events_received_at", "received_at"),  # for the cleanup
    )

    id: Mapped[uuid.UUID]
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    device_id: Mapped[uuid.UUID]
    accessor_id: Mapped[uuid.UUID | None]  # NULL: a server the device's scans have not reported
    tool_id: Mapped[str] = mapped_column(String(64))
    server_name: Mapped[str] = mapped_column(String(100))
    direction: Mapped[str] = mapped_column(String(12))
    method: Mapped[str] = mapped_column(String(64))
    tool_name: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(12))
    # [{"rule_id", "severity", "count"}], validated by app.devices.mcp_events_schemas.
    rules: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    at: Mapped[datetime]  # when the proxy saw it (device clock, never later than received_at)
    received_at: Mapped[datetime] = mapped_column(server_default=text("now()"))
