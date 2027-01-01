"""MCP proxy risk engine: stores AI-005 / AI-006 for one device (logic in app.rules.ai_mcp).

Runs in the transaction of an MCP events upload (app.devices.mcp_events_service) and of a
findings upload (app.devices.findings_service), because a scan can change whether a server can
send data out, and a device whose proxy went quiet still uploads scans: that is when a risk
whose last event is older than 30 days gets resolved.

Risk rows are findings with rule_id AI-005 / AI-006, asset_id NULL and accessor_id = the MCP
server accessor. Upserted on dedup_key (device id + rule + accessor + secret rule), so the same
risk moves last_seen_at and a resolved one reopens; a suppressed one stays suppressed. Every
open AI-005 / AI-006 of the device's servers that does not hold any more is resolved.
"""

import uuid
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import case, func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.exposure.models import Accessor, Finding
from app.rules.ai_device import RiskCounts
from app.rules.ai_mcp import (
    BLOCKED_ACTIONS,
    MCP_RULES,
    SENT_ACTIONS,
    WINDOW,
    EventGroup,
    ServerInfo,
    compute_mcp_risks,
    mcp_risk_key,
)
from app.rules.catalog import VERSION

SOURCE_KIND = "device"
_GROUP_ACTIONS = ("logged", "redacted", "blocked")
if set(_GROUP_ACTIONS) != {*SENT_ACTIONS, *BLOCKED_ACTIONS}:
    raise RuntimeError("the MCP risk query and app.rules.ai_mcp disagree on actions")

# One row per (tool, server, secret rule, severity, action, MCP tool name) of the window.
# Each event holds a rule at most once (the upload merges repeats), so count(*) counts events.
# The actions are SENT_ACTIONS + BLOCKED_ACTIONS of app.rules.ai_mcp (checked below).
_GROUPS_SQL = text("""
    SELECT e.tool_id, e.server_name,
           r.value ->> 'rule_id' AS rule_id,
           r.value ->> 'severity' AS severity,
           e.action, e.tool_name,
           count(*) AS events,
           coalesce(sum((r.value ->> 'count')::bigint), 0)::bigint AS matches,
           min(e.at) AS first_at,
           max(e.at) AS last_at
      FROM mcp_events e
     CROSS JOIN LATERAL jsonb_array_elements(e.rules) AS r(value)
     WHERE e.organization_id = :org
       AND e.device_id = :device
       AND e.direction = 'to_server'
       AND e.action IN ('logged', 'redacted', 'blocked')
       AND e.at >= :since
     GROUP BY e.tool_id, e.server_name, r.value ->> 'rule_id', r.value ->> 'severity',
              e.action, e.tool_name
""")


def device_servers(
    db: Session, organization_id: uuid.UUID, device_id: uuid.UUID
) -> dict[tuple[str, str], ServerInfo]:
    """The device's MCP server accessors by (tool id, server name)."""
    rows = db.execute(
        select(Accessor.id, Accessor.product, Accessor.name, Accessor.can_send_out).where(
            Accessor.organization_id == organization_id,
            Accessor.source_kind == SOURCE_KIND,
            Accessor.source_id == device_id,
            Accessor.accessor_type == "mcp_server",
        )
    ).all()
    return {
        (product or "", name): ServerInfo(acc_id, product or "", name, can_send_out)
        for acc_id, product, name, can_send_out in rows
    }


def event_groups(
    db: Session, organization_id: uuid.UUID, device_id: uuid.UUID, since: datetime
) -> list[EventGroup]:
    rows = db.execute(
        _GROUPS_SQL,
        {
            "org": organization_id,
            "device": device_id,
            "since": since,
        },
    ).all()
    return [
        EventGroup(
            tool_id=r.tool_id,
            server_name=r.server_name,
            rule_id=r.rule_id or "",
            severity=r.severity or "",
            action=r.action,
            tool_name=r.tool_name,
            events=int(r.events),
            matches=int(r.matches),
            first_at=r.first_at,
            last_at=r.last_at,
        )
        for r in rows
    ]


def _upsert(db: Session, rows: list[dict[str, Any]]) -> list[uuid.UUID]:
    if not rows:
        return []
    reopen = Finding.status == "resolved"  # holds again; a suppressed risk stays suppressed
    stmt = insert(Finding).values(rows)
    stmt = stmt.on_conflict_do_update(
        constraint="uq_findings_org_dedup_key",
        set_={
            "severity": stmt.excluded.severity,
            "rule_version": stmt.excluded.rule_version,
            "details": stmt.excluded.details,
            "last_seen_at": func.now(),
            "status": case((reopen, "open"), else_=Finding.status),
            "resolved_at": case((reopen, None), else_=Finding.resolved_at),
        },
    ).returning(Finding.id)
    return list(db.execute(stmt).scalars())


def evaluate(
    db: Session,
    organization_id: uuid.UUID,
    device_id: uuid.UUID,
    *,
    now: datetime | None = None,
) -> RiskCounts:
    """Evaluate AI-005 / AI-006 for one device and store the result. Does NOT commit."""
    now = now or datetime.now(UTC)
    servers = device_servers(db, organization_id, device_id)
    groups = event_groups(db, organization_id, device_id, now - WINDOW) if servers else []
    risks = compute_mcp_risks(groups, servers)

    rows = sorted(
        (
            {
                "organization_id": organization_id,
                "rule_id": r.rule_id,
                "rule_version": VERSION,
                "severity": r.severity,
                "status": "open",
                "asset_id": None,
                "accessor_id": r.accessor_id,
                "details": r.details,
                "dedup_key": mcp_risk_key(device_id, r.rule_id, r.subject),
            }
            for r in risks
        ),
        key=lambda row: row["dedup_key"],
    )
    produced = _upsert(db, rows)

    resolved = []
    server_ids = sorted({s.id for s in servers.values()})
    if server_ids:
        resolved = db.execute(
            update(Finding)
            .where(
                Finding.organization_id == organization_id,
                Finding.status == "open",
                Finding.rule_id.in_(MCP_RULES),
                Finding.accessor_id.in_(server_ids),
                Finding.id.not_in(produced),
            )
            .values(status="resolved", resolved_at=func.now())
            .returning(Finding.id)
        ).all()

    by_rule: dict[str, int] = defaultdict(int)
    for r in risks:
        by_rule[r.rule_id] += 1
    return RiskCounts(risks=len(risks), resolved_risks=len(resolved), by_rule=dict(by_rule))
