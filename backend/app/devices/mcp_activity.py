"""Read side of the local MCP proxy's events, for the dashboard's "AI activity" section.

- wrapped_servers: the device's MCP server accessors with attributes.wrapped = true (set by the
  latest events upload).
- servers: the device's current MCP servers (same rule as the exposure page: seen at or after
  the latest complete scan, or every one before any complete scan), plus any wrapped one and
  any server that has events, including servers the scans have not reported (accessor_id None).
  Events are matched to servers by (tool id, server name), so events stored before a scan
  reported their server still count.
- events_7d: logged / redacted / blocked events of the last 7 days; last_event_at: the latest
  event of any action still stored.
- recent: the 50 latest events still stored, newest first. Rule ids, severities and counts only.

Events are deleted after MCP_EVENTS_RETENTION_DAYS (never within the 7 days above). A server
then has no last_event_at, and one that only its events named is no longer listed.

Every function takes a session whose tenant context is already set (RLS) and also filters by
organization id explicitly. A fixed handful of queries per request, whatever the size.
"""

import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.devices.mcp_events_models import McpEvent
from app.devices.mcp_events_schemas import (
    DeviceMcpActivity,
    DeviceMcpActivityRow,
    EventCounts,
    McpEventOut,
    McpServerActivity,
    RuleHitOut,
    WrappedServerOut,
)
from app.devices.models import Device
from app.exposure.models import Accessor
from app.exposure.queries import upload_times

SOURCE_KIND = "device"
RECENT = 50
COUNTS_WINDOW = timedelta(days=7)
COUNTED = ("logged", "redacted", "blocked")


def _is_wrapped(attributes: dict | None) -> bool:
    return bool(attributes) and attributes.get("wrapped") is True


def _rules_out(raw: object) -> list[RuleHitOut]:
    out: list[RuleHitOut] = []
    for hit in raw if isinstance(raw, list) else []:
        if (
            isinstance(hit, dict)
            and isinstance(hit.get("rule_id"), str)
            and hit.get("severity") in ("high", "medium", "low")
            and isinstance(hit.get("count"), int)
        ):
            out.append(
                RuleHitOut(rule_id=hit["rule_id"], severity=hit["severity"], count=hit["count"])
            )
    return out


def device_mcp_activity(
    db: Session, org_id: uuid.UUID, device_id: uuid.UUID, *, now: datetime | None = None
) -> DeviceMcpActivity | None:
    device = db.execute(
        select(Device.id).where(Device.id == device_id, Device.organization_id == org_id)
    ).scalar_one_or_none()
    if device is None:
        return None
    now = now or datetime.now(UTC)
    since = now - COUNTS_WINDOW
    _, cutoff = upload_times(db, org_id, [device_id]).get(device_id, (None, None))

    # 1. The device's MCP server accessors.
    accessors = db.execute(
        select(
            Accessor.id,
            Accessor.product,
            Accessor.name,
            Accessor.can_send_out,
            Accessor.attributes,
            Accessor.last_seen_at,
        ).where(
            Accessor.organization_id == org_id,
            Accessor.source_kind == SOURCE_KIND,
            Accessor.source_id == device_id,
            Accessor.accessor_type == "mcp_server",
        )
    ).all()

    # 2. Event counts per server and action: last 7 days, and the latest one stored.
    stats = db.execute(
        select(
            McpEvent.tool_id,
            McpEvent.server_name,
            McpEvent.action,
            func.count().filter(McpEvent.at >= since),
            func.max(McpEvent.at),
        )
        .where(McpEvent.organization_id == org_id, McpEvent.device_id == device_id)
        .group_by(McpEvent.tool_id, McpEvent.server_name, McpEvent.action)
    ).all()

    # 3. The latest events.
    recent = db.execute(
        select(McpEvent)
        .where(McpEvent.organization_id == org_id, McpEvent.device_id == device_id)
        .order_by(McpEvent.at.desc(), McpEvent.id)
        .limit(RECENT)
    ).scalars()

    counts: dict[tuple[str, str], dict[str, int]] = defaultdict(dict)
    last_at: dict[tuple[str, str], datetime] = {}
    for tool_id, server_name, action, n7d, latest in stats:
        key = (tool_id, server_name)
        if action in COUNTED:
            counts[key][action] = counts[key].get(action, 0) + int(n7d or 0)
        if latest is not None and (key not in last_at or latest > last_at[key]):
            last_at[key] = latest

    servers: dict[tuple[str, str], McpServerActivity] = {}
    wrapped: list[WrappedServerOut] = []
    for acc_id, product, name, can_send_out, attributes, last_seen_at in accessors:
        key = (product or "", name)
        is_wrapped = _is_wrapped(attributes)
        if is_wrapped:
            wrapped.append(WrappedServerOut(accessor_id=acc_id, tool_id=key[0], server_name=name))
        current = cutoff is None or last_seen_at >= cutoff
        if not (current or is_wrapped or key in last_at):
            continue
        servers[key] = McpServerActivity(
            accessor_id=acc_id,
            tool_id=key[0],
            server_name=name,
            can_send_out=can_send_out,
            wrapped=is_wrapped,
        )
    for key in last_at:
        servers.setdefault(
            key,
            McpServerActivity(
                accessor_id=None,
                tool_id=key[0],
                server_name=key[1],
                can_send_out=None,
                wrapped=False,
            ),
        )
    for key, s in servers.items():
        s.events_7d = EventCounts(**counts.get(key, {}))
        s.last_event_at = last_at.get(key)

    return DeviceMcpActivity(
        wrapped_servers=sorted(wrapped, key=lambda w: (w.tool_id, w.server_name)),
        servers=[servers[k] for k in sorted(servers)],
        recent=[
            McpEventOut(
                id=e.id,
                at=e.at,
                tool_id=e.tool_id,
                server_name=e.server_name,
                accessor_id=e.accessor_id,
                direction=e.direction,
                method=e.method,
                tool_name=e.tool_name,
                action=e.action,
                rules=_rules_out(e.rules),
            )
            for e in recent
        ],
    )


def list_mcp_activity(
    db: Session, org_id: uuid.UUID, *, now: datetime | None = None
) -> list[DeviceMcpActivityRow]:
    devices = db.execute(select(Device).where(Device.organization_id == org_id)).scalars().all()
    if not devices:
        return []
    now = now or datetime.now(UTC)
    since = now - COUNTS_WINDOW

    wrapped = dict(
        db.execute(
            select(Accessor.source_id, func.count())
            .where(
                Accessor.organization_id == org_id,
                Accessor.source_kind == SOURCE_KIND,
                Accessor.accessor_type == "mcp_server",
                Accessor.attributes["wrapped"].astext == "true",
            )
            .group_by(Accessor.source_id)
        ).all()
    )

    counts: dict[uuid.UUID, dict[str, int]] = defaultdict(dict)
    last_at: dict[uuid.UUID, datetime] = {}
    for device_id, action, n7d, latest in db.execute(
        select(
            McpEvent.device_id,
            McpEvent.action,
            func.count().filter(McpEvent.at >= since),
            func.max(McpEvent.at),
        )
        .where(McpEvent.organization_id == org_id)
        .group_by(McpEvent.device_id, McpEvent.action)
    ).all():
        if action in COUNTED:
            counts[device_id][action] = int(n7d or 0)
        if latest is not None and (device_id not in last_at or latest > last_at[device_id]):
            last_at[device_id] = latest

    rows = [
        DeviceMcpActivityRow(
            device_id=d.id,
            name=d.name,
            platform=d.platform,
            wrapped_servers=wrapped.get(d.id, 0),
            events_7d=EventCounts(**counts.get(d.id, {})),
            last_event_at=last_at.get(d.id),
        )
        for d in devices
    ]
    rows.sort(key=lambda r: (-r.events_7d.redacted - r.events_7d.logged, r.name, str(r.device_id)))
    return rows
