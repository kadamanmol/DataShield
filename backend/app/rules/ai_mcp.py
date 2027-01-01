"""MCP proxy risk rules (AI-005, AI-006): pure grouping logic, no database.

The local MCP proxy on a Mac reports an event whenever a `tools/call` request or result holds a
secret (rule ids and counts only). The engine (app.rules.ai_mcp_engine) sums a device's recent
events per (tool, server, secret rule, action, MCP tool name) in SQL and hands the sums here:

  AI-005  Secret sent to an AI tool that can send data out
          to_server events, action logged or redacted, to a server whose accessor has
          can_send_out true. Severity = the secret rule's severity (worst seen).
  AI-006  Secret blocked before reaching an AI tool
          to_server events, action blocked, to any known server. Low, informational.

One risk per (server accessor, secret rule) and rule. Only events of the last WINDOW count: a
risk with no such event for 30 days is resolved by the engine, and reopens when one comes back.
Events for a server the device's scans have not reported (no accessor) raise no risk.

details hold counts, times, MCP tool names and actions, never argument or result text.
"""

import hashlib
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

RULE_SENT = "AI-005"
RULE_BLOCKED = "AI-006"
MCP_RULES = (RULE_SENT, RULE_BLOCKED)
# The severity logic each rule names in the rules file; the file and this module must agree.
SEVERITY_LOGIC = {RULE_SENT: "secret_rule_severity", RULE_BLOCKED: "low"}

WINDOW_DAYS = 30
WINDOW = timedelta(days=WINDOW_DAYS)
MAX_TOOL_NAMES = 20  # MCP tool names listed per risk

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
SENT_ACTIONS = ("logged", "redacted")
BLOCKED_ACTIONS = ("blocked",)


@dataclass(frozen=True)
class EventGroup:
    """Sum of one device's to_server events for one (tool, server, secret rule, severity,
    action, MCP tool name) within the window."""

    tool_id: str
    server_name: str
    rule_id: str  # the secret rule
    severity: str
    action: str
    tool_name: str
    events: int
    matches: int
    first_at: datetime
    last_at: datetime


@dataclass(frozen=True)
class ServerInfo:
    """A device's MCP server accessor."""

    id: uuid.UUID
    tool_id: str
    name: str
    can_send_out: bool | None


@dataclass
class McpRisk:
    rule_id: str
    severity: str
    accessor_id: uuid.UUID
    secret_rule_id: str
    details: dict[str, Any]

    @property
    def subject(self) -> str:
        return f"{self.accessor_id}\x00{self.secret_rule_id}"


@dataclass
class _Bucket:
    server: ServerInfo
    events: int = 0
    matches: int = 0
    by_action: dict[str, int] = field(default_factory=dict)
    severities: set[str] = field(default_factory=set)
    tool_names: set[str] = field(default_factory=set)
    first_at: datetime | None = None
    last_at: datetime | None = None
    latest: tuple[datetime, str, str] | None = None  # (at, action, tool_name) of the last


def mcp_risk_key(device_id: uuid.UUID, rule_id: str, subject: str) -> str:
    """Same recipe as app.rules.ai_device.risk_key: device id + rule id + subject."""
    return hashlib.sha256(f"device:{device_id}\x00{rule_id}\x00{subject}".encode()).hexdigest()


def rule_for(action: str, can_send_out: bool | None) -> str | None:
    """Which rule a to_server event with this action feeds, if any."""
    if action in BLOCKED_ACTIONS:
        return RULE_BLOCKED
    if action in SENT_ACTIONS and can_send_out is True:
        return RULE_SENT
    return None


def compute_mcp_risks(
    groups: Iterable[EventGroup], servers: Mapping[tuple[str, str], ServerInfo]
) -> list[McpRisk]:
    """Every AI-005 / AI-006 risk that holds for the summed events.

    servers maps (tool id, server name) to the device's MCP server accessor. Groups whose
    server is unknown, whose severity is not one of high/medium/low, or whose action feeds
    neither rule are skipped.
    """
    buckets: dict[tuple[str, uuid.UUID, str], _Bucket] = {}
    for g in groups:
        server = servers.get((g.tool_id, g.server_name))
        if server is None or g.severity not in SEVERITY_RANK or g.events <= 0:
            continue
        rule = rule_for(g.action, server.can_send_out)
        if rule is None:
            continue
        b = buckets.setdefault((rule, server.id, g.rule_id), _Bucket(server))
        b.events += g.events
        b.matches += max(g.matches, 0)
        b.by_action[g.action] = b.by_action.get(g.action, 0) + g.events
        b.severities.add(g.severity)
        if g.tool_name:
            b.tool_names.add(g.tool_name)
        b.first_at = g.first_at if b.first_at is None else min(b.first_at, g.first_at)
        b.last_at = g.last_at if b.last_at is None else max(b.last_at, g.last_at)
        candidate = (g.last_at, g.action, g.tool_name)
        if b.latest is None or candidate > b.latest:
            b.latest = candidate

    risks: list[McpRisk] = []
    for (rule, accessor_id, secret_rule), b in sorted(
        buckets.items(), key=lambda kv: (kv[0][0], str(kv[0][1]), kv[0][2])
    ):
        if b.first_at is None or b.last_at is None or b.latest is None:
            continue  # never: a bucket exists only once a group was added
        worst = min(b.severities, key=SEVERITY_RANK.__getitem__)
        details = {
            "tool_id": b.server.tool_id,
            "server": b.server.name,
            "secret_rule_id": secret_rule,
            "secret_severity": worst,
            "events": b.events,
            "matches": b.matches,
            "by_action": dict(sorted(b.by_action.items())),
            "first_event_at": b.first_at.isoformat(),
            "last_event_at": b.last_at.isoformat(),
            "tool_name": b.latest[2],
            "action": b.latest[1],
            "tool_names": sorted(b.tool_names)[:MAX_TOOL_NAMES],
            "window_days": WINDOW_DAYS,
        }
        severity = worst if rule == RULE_SENT else "low"
        risks.append(McpRisk(rule, severity, accessor_id, secret_rule, details))
    return risks
