"""Store one MCP events upload from a device, in one transaction.

  event            -> mcp_events row (id from the agent; a resent id is ignored)
  event's server   -> accessor_id = the accessor whose key is
                      server_key(device id, tool id, server name), as the findings upload
                      builds it; NULL when the device's scans have not reported that server
  wrapped_servers  -> accessors.attributes.wrapped = true for the listed MCP servers of the
                      device and false for the device's other MCP servers (latest batch wins)
  then             -> AI-005 / AI-006 risks for the device (app.rules.ai_mcp_engine)
  last             -> remediations verified / reopened (app.remediation.sync)

Only the fields of the strict upload schema are stored (rules as rule id, severity and count),
never any argument or result text. Keys are built from the device id that the credential
proved, so a device can only reach its own accessors.
"""

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, literal_column, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.devices.findings_service import server_key
from app.devices.mcp_events_models import McpEvent
from app.devices.mcp_events_schemas import McpEventsUpload
from app.devices.models import Device
from app.exposure.models import Accessor
from app.remediation import sync as remediation_sync
from app.rules import ai_mcp_engine
from app.rules.ai_device import RiskCounts

SOURCE_KIND = "device"
CHUNK = 1000  # 13 columns per row: well under PostgreSQL's 65535 bind parameters


@dataclass
class McpIngestResult:
    received: int  # events in the batch (after merging repeated ids)
    accepted: int  # newly stored
    unknown_servers: int  # stored events whose server the device's scans have not reported
    wrapped_servers: int  # listed wrapped servers that matched an accessor
    risks: RiskCounts


def _chunks(rows: Sequence[dict[str, Any]]) -> Iterable[Sequence[dict[str, Any]]]:
    for i in range(0, len(rows), CHUNK):
        yield rows[i : i + CHUNK]


def _mcp_server_scope(organization_id: uuid.UUID, device_id: uuid.UUID) -> tuple:
    return (
        Accessor.organization_id == organization_id,
        Accessor.source_kind == SOURCE_KIND,
        Accessor.source_id == device_id,
        Accessor.accessor_type == "mcp_server",
    )


def ingest(
    db: Session,
    device: Device,
    organization_id: uuid.UUID,
    body: McpEventsUpload,
    *,
    now: datetime | None = None,
) -> McpIngestResult:
    """Apply the upload. Does NOT commit; the caller commits (or rolls back) once."""
    now = now or datetime.now(UTC)
    dev = device.id
    scope = _mcp_server_scope(organization_id, dev)

    # 1. The device's MCP server accessors named by this batch.
    wanted = {server_key(dev, e.tool_id, e.server_name) for e in body.events}
    wrapped_keys = {server_key(dev, w.tool_id, w.server_name) for w in body.wrapped_servers}
    wanted |= wrapped_keys
    known: dict[str, uuid.UUID] = {}
    if wanted:
        known = dict(
            db.execute(
                select(Accessor.external_key, Accessor.id).where(
                    *scope, Accessor.external_key.in_(sorted(wanted))
                )
            ).all()
        )

    # 2. Events. A time ahead of the server's clock is stored as the upload time, so a
    # device clock running fast cannot keep a risk open.
    rows: dict[uuid.UUID, dict[str, Any]] = {}
    for e in body.events:
        rows.setdefault(
            e.id,
            {
                "id": e.id,
                "organization_id": organization_id,
                "device_id": dev,
                "accessor_id": known.get(server_key(dev, e.tool_id, e.server_name)),
                "tool_id": e.tool_id,
                "server_name": e.server_name,
                "direction": e.direction,
                "method": e.method,
                "tool_name": e.tool_name,
                "action": e.action,
                "rules": [
                    {"rule_id": h.rule_id, "severity": h.severity, "count": h.count}
                    for h in e.rules
                ],
                "at": min(e.at, now),
            },
        )
    ordered = [rows[k] for k in sorted(rows, key=str)]
    accepted: list[uuid.UUID] = []
    for chunk in _chunks(ordered):
        accepted += list(
            db.execute(
                insert(McpEvent)
                .values(list(chunk))
                .on_conflict_do_nothing(constraint="pk_mcp_events")
                .returning(McpEvent.id)
            ).scalars()
        )
    accepted_ids = set(accepted)
    unknown = sum(1 for r in ordered if r["id"] in accepted_ids and r["accessor_id"] is None)

    # 3. Wrapped flags from this (the latest) batch, on every MCP server of the device.
    is_wrapped = Accessor.external_key.in_(sorted(wrapped_keys))
    db.execute(
        update(Accessor)
        .where(*scope)
        .values(
            attributes=func.coalesce(Accessor.attributes, func.jsonb_build_object()).op("||")(
                func.jsonb_build_object(literal_column("'wrapped'"), is_wrapped)
            )
        )
        .execution_options(synchronize_session=False)
    )

    # 4. Risk rules on the stored events.
    risks = ai_mcp_engine.evaluate(db, organization_id, dev, now=now)
    # A risk that resolved verifies its remediation; one that came back reopens it.
    remediation_sync.after_device_scan(db, organization_id, dev)
    return McpIngestResult(
        received=len(ordered),
        accepted=len(accepted),
        unknown_servers=unknown,
        wrapped_servers=sum(1 for k in wrapped_keys if k in known),
        risks=risks,
    )
