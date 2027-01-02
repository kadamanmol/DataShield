"""Response models of the organization-wide read API (Overview, AI access and Findings pages).

Like the exposure API, nothing here can carry a secret value or a fingerprint.
"""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.devices.mcp_events_schemas import EventCounts
from app.exposure.schemas import DeviceExposureRow, RemediationState, SeverityCounts
from app.remediation.schemas import FixFinding, StateCounts

AiNote = Literal["likely-example", "ai-label"]


class OrgFinding(FixFinding):
    """One finding of any device or cloud account, with where it is and who reaches it."""

    device_name: str | None = None
    cloud_account_name: str | None = None
    tools: list[str] = Field(default_factory=list)  # ids of the AI tools that reach it
    line: int | None = None  # secrets only
    ai_note: AiNote | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    remediation_state: RemediationState | None = None


class OrgTool(BaseModel):
    """One AI tool over every device that has it now."""

    tool_id: str
    name: str
    devices: int
    open_risks: int = 0
    high_risks: int = 0


class CloudAccountSummary(BaseModel):
    id: uuid.UUID
    name: str
    open_findings: SeverityCounts = Field(default_factory=SeverityCounts)


class McpDeviceEvents(BaseModel):
    device_id: uuid.UUID
    name: str
    events: int


class McpSummary(BaseModel):
    """Proxy events of the last window_days days (each held at least one secret)."""

    window_days: int
    events: EventCounts = Field(default_factory=EventCounts)
    top_devices: list[McpDeviceEvents] = Field(default_factory=list)


class Overview(BaseModel):
    devices: int  # not revoked
    devices_scanned: int  # of those, the ones that uploaded a scan
    last_upload_at: datetime | None
    open_risks: SeverityCounts
    open_secrets: SeverityCounts
    open_cloud: SeverityCounts
    folders: int
    files_with_secrets: int
    tools: list[OrgTool]
    fix_first: list[OrgFinding]
    fixes: StateCounts
    top_devices: list[DeviceExposureRow]  # with open risks only, the worst first
    cloud_accounts: list[CloudAccountSummary]
    mcp: McpSummary


class ReachSecret(BaseModel):
    finding_id: uuid.UUID
    rule_id: str
    severity: Literal["high", "medium", "low"]
    line: int | None
    ai_note: AiNote | None = None


class ReachRisk(BaseModel):
    finding_id: uuid.UUID
    rule_id: str
    title: str
    severity: Literal["high", "medium", "low"]
    remediation_state: RemediationState | None = None


class ReachFile(BaseModel):
    """A file with open findings under the folder."""

    asset_id: uuid.UUID
    path: str
    severity: Literal["high", "medium", "low"]
    secrets: list[ReachSecret] = Field(default_factory=list)
    risks: list[ReachRisk] = Field(default_factory=list)  # the worst first


class ReachFolder(BaseModel):
    """A folder of one device that the tool reaches. A file below two reached folders is listed
    once, under the deepest."""

    asset_id: uuid.UUID
    device_id: uuid.UUID
    device_name: str
    path: str
    write: bool
    egress: bool  # the tool can send data out on this device
    servers: list[str]
    severity: Literal["high", "medium", "low"] | None  # worst open finding in or on it
    risks: list[ReachRisk] = Field(default_factory=list)  # about the folder itself
    files_total: int
    files: list[ReachFile]  # the worst first, at most FILES_PER_FOLDER


class ToolReach(BaseModel):
    tool_id: str
    folders_total: int  # after the only_risks filter
    offset: int
    folders: list[ReachFolder]
