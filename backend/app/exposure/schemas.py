"""Response models of the exposure read API (interface fixed in the second-wave plan).

Nothing here can carry a fingerprint or a secret value: findings expose only the rule, the
severity, the file's display path and the line number; risks (AI-* rules) expose the same plus
which tools reach the file or folder; MCP proxy risks (AI-005 / AI-006) expose rule ids,
counts and times of the proxy's events, never argument or result text.
"""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["high", "medium", "low"]
DeviceStatus = Literal["active", "revoked"]
# The state of the finding's fix (app.remediation), None when nobody started one.
RemediationState = Literal["open", "in_progress", "fixed_pending_verify", "verified", "dismissed"]


class SeverityCounts(BaseModel):
    high: int = 0
    medium: int = 0
    low: int = 0


class DeviceExposureRow(BaseModel):
    device_id: uuid.UUID
    name: str
    platform: str
    status: DeviceStatus
    last_seen_at: datetime | None
    last_upload_at: datetime | None
    tools: int
    folders: int
    open_findings: int  # secrets only
    by_severity: SeverityCounts
    open_risks: int = 0  # AI-* risk findings
    risks_by_severity: SeverityCounts = Field(default_factory=SeverityCounts)


class DeviceInfo(BaseModel):
    id: uuid.UUID
    name: str
    platform: str
    status: DeviceStatus
    last_seen_at: datetime | None
    last_upload_at: datetime | None


class ExposureSummary(BaseModel):
    tools: int
    folders: int
    open_findings: int  # secrets only
    by_severity: SeverityCounts
    open_risks: int = 0
    risks_by_severity: SeverityCounts = Field(default_factory=SeverityCounts)


class ReachOut(BaseModel):
    folder_path: str
    write: bool
    how: str
    open_findings: int


class ServerOut(BaseModel):
    name: str
    egress: bool
    reaches: list[ReachOut] = Field(default_factory=list)


class ToolOut(BaseModel):
    tool_id: str
    name: str
    egress: bool = False  # any of its servers can send data off the device
    servers: list[ServerOut] = Field(default_factory=list)


class ReachableBy(BaseModel):
    tool_id: str
    server: str
    write: bool
    egress: bool  # this server itself can send data out
    tool_egress: bool = False  # the tool can send it out through any of its servers


class FindingOut(BaseModel):
    id: uuid.UUID
    rule_id: str
    severity: Severity
    path: str
    line: int | None
    folder_path: str | None
    status: Literal["open", "resolved"]
    # Set when the on-device AI lowered the finding (likely-example) or found it (ai-label).
    ai_note: Literal["likely-example", "ai-label"] | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    reachable_by: list[ReachableBy] = Field(default_factory=list)
    remediation_state: RemediationState | None = None


class RiskSubject(BaseModel):
    kind: Literal["file", "folder", "server"]
    path: str  # server risks: "<tool id>/<server name>"
    tool_id: str | None = None  # folder and server risks only
    server: str | None = None


class SecretRef(BaseModel):
    """One open secret in the file: its rule, line and severity, never its value or
    fingerprint."""

    rule_id: str
    line: int | None
    severity: str


class FileEvidence(BaseModel):
    """AI-001 / AI-004: the file's open secrets and every tool that can read it."""

    secrets: list[SecretRef] = Field(default_factory=list)
    reachable_by: list[ReachableBy] = Field(default_factory=list)


class FolderEvidence(BaseModel):
    """AI-002 / AI-003: one server's reach into one folder."""

    tool_id: str
    server: str
    folder_path: str
    write: bool
    egress: bool  # the tool can send data out through any of its servers
    how: str
    open_secrets: int


class McpEvidence(BaseModel):
    """AI-005 / AI-006: secrets the local MCP proxy saw in requests to one server, over the
    last window_days days. Rule ids, counts and times only, never a value or any text."""

    tool_id: str
    server: str
    secret_rule_id: str
    secret_severity: Severity
    events: int
    matches: int
    by_action: dict[str, int] = Field(default_factory=dict)  # logged / redacted / blocked
    first_event_at: datetime
    last_event_at: datetime
    tool_name: str  # the MCP tool of the latest event ("" when unknown)
    action: str  # what the proxy did with the latest event
    tool_names: list[str] = Field(default_factory=list)
    window_days: int


class RiskOut(BaseModel):
    id: uuid.UUID
    rule_id: Literal["AI-001", "AI-002", "AI-003", "AI-004", "AI-005", "AI-006"]
    title: str
    severity: Severity
    status: Literal["open", "resolved"]
    fix: str
    first_seen_at: datetime
    last_seen_at: datetime
    subject: RiskSubject
    evidence: FileEvidence | FolderEvidence | McpEvidence
    remediation_state: RemediationState | None = None


class DeviceExposure(BaseModel):
    device: DeviceInfo
    summary: ExposureSummary
    tools: list[ToolOut]
    findings: list[FindingOut]  # secrets only
    risks: list[RiskOut] = Field(default_factory=list)
    # Whether the on-device AI checks ran on the last scan ("on", "off-...", or None when the
    # agent didn't say: older agents and scans before the AI layer).
    ai_checks: str | None = None
