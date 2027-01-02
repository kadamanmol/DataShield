"""Request/response models for the local MCP proxy's events (wave 2 contract, track 3, P2).

POST /v1/devices/mcp-events carries what the Mac agent's MCP proxy saw: which server and tool a
`tools/call` went to, which secret rules matched and how often, and what the proxy did (logged,
redacted, blocked, too_large). Never any argument or result text.

Strict on purpose, like the findings upload: unknown keys are rejected (so nothing the schema
does not name is ever stored), types are not coerced, every string is bounded and most are a
closed set or a narrow pattern, so an event cannot carry free text.

This module depends on pydantic only, so it is unit-tested without a database.
"""

import re
import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

MAX_EVENTS = 1000
MAX_WRAPPED_SERVERS = 1000
MAX_RULES_PER_EVENT = 50
MAX_RULE_COUNT = 1_000_000  # matches of one rule in one message
MAX_SERVER_NAME = 100  # as in the findings upload, so events land on the same accessors
MAX_TOOL_NAME = 128  # MCP tool names are 1 to 128 characters

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

# Same pattern as a tool id and a secret rule id in the findings upload.
Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")]
# MCP tool names: letters, digits, "_", "-" and "." (the MCP spec's set). Empty when the proxy
# could not read it (e.g. a message too large to check).
ToolName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.-]{0,128}$")]
# A JSON-RPC method such as "tools/call"; empty when unknown.
Method = Annotated[str, StringConstraints(pattern=r"^([a-z][A-Za-z0-9_/]{0,63})?$")]
Severity = Literal["high", "medium", "low"]
Direction = Literal["to_server", "from_server"]
Action = Literal["logged", "redacted", "blocked", "too_large"]

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}


def _server_name(v: str) -> str:
    if _CONTROL.search(v):
        raise ValueError("must not contain control characters")
    return v


class _Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class RuleHit(_Strict):
    rule_id: Slug
    severity: Severity
    count: int = Field(ge=1, le=MAX_RULE_COUNT)


class WrappedServer(_Strict):
    tool_id: Slug
    server_name: str = Field(min_length=1, max_length=MAX_SERVER_NAME)

    check_name = field_validator("server_name")(_server_name)


class McpEvent(_Strict):
    id: uuid.UUID
    at: AwareDatetime
    tool_id: Slug
    server_name: str = Field(min_length=1, max_length=MAX_SERVER_NAME)
    direction: Direction
    method: Method
    tool_name: ToolName
    action: Action
    rules: list[RuleHit] = Field(default_factory=list, max_length=MAX_RULES_PER_EVENT)

    check_name = field_validator("server_name")(_server_name)

    @model_validator(mode="after")
    def _consistent(self) -> "McpEvent":
        if self.action == "blocked" and self.direction != "to_server":
            raise ValueError("only requests to a server can be blocked")
        if self.action != "too_large" and not self.rules:
            raise ValueError("an event needs at least one rule hit unless it is too_large")
        # One entry per rule: repeats are merged (counts added, worst severity kept).
        merged: dict[str, RuleHit] = {}
        for hit in self.rules:
            seen = merged.get(hit.rule_id)
            if seen is None:
                merged[hit.rule_id] = hit
                continue
            worst = min(seen.severity, hit.severity, key=SEVERITY_RANK.__getitem__)
            merged[hit.rule_id] = RuleHit(
                rule_id=hit.rule_id,
                severity=worst,
                count=min(seen.count + hit.count, MAX_RULE_COUNT),
            )
        self.rules = [merged[k] for k in sorted(merged)]
        return self


class McpEventsUpload(_Strict):
    schema_version: Literal[1]
    device_time: AwareDatetime
    wrapped_servers: list[WrappedServer] = Field(max_length=MAX_WRAPPED_SERVERS)
    events: list[McpEvent] = Field(max_length=MAX_EVENTS)


class McpEventsUploadResponse(BaseModel):
    accepted: int  # newly stored events; replayed event ids are ignored


# ---------------------------------------------------------------- read API


class EventCounts(BaseModel):
    logged: int = 0
    redacted: int = 0
    blocked: int = 0


class RuleHitOut(BaseModel):
    rule_id: str
    severity: Severity
    count: int


class McpEventOut(BaseModel):
    id: uuid.UUID
    at: datetime
    tool_id: str
    server_name: str
    accessor_id: uuid.UUID | None
    direction: Direction
    method: str
    tool_name: str
    action: Action
    rules: list[RuleHitOut] = Field(default_factory=list)


class WrappedServerOut(BaseModel):
    accessor_id: uuid.UUID
    tool_id: str
    server_name: str


class McpServerActivity(BaseModel):
    accessor_id: uuid.UUID | None  # None: a server the device's scans have not reported
    tool_id: str
    server_name: str
    can_send_out: bool | None
    wrapped: bool
    events_7d: EventCounts = Field(default_factory=EventCounts)
    last_event_at: datetime | None = None  # None: no event still stored


class DeviceMcpActivity(BaseModel):
    wrapped_servers: list[WrappedServerOut] = Field(default_factory=list)
    servers: list[McpServerActivity] = Field(default_factory=list)
    recent: list[McpEventOut] = Field(default_factory=list)  # newest first, at most 50


class DeviceMcpActivityRow(BaseModel):
    device_id: uuid.UUID
    name: str
    platform: str
    wrapped_servers: int
    events_7d: EventCounts = Field(default_factory=EventCounts)
    last_event_at: datetime | None = None  # None: no event still stored
