"""Request/response models for POST /v1/devices/findings (contract: device-findings-v1).

Schema version 2 adds two optional fields from the on-device AI checks: a finding's `ai_note`
and the batch's `ai_checks` status. Version 1 batches are still accepted, without them.

Strict on purpose: unknown fields are rejected, types are not coerced, every string and list has
a limit, and a finding can only carry a 64-hex-character fingerprint, never a secret value.
"""

import re
import uuid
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

MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_TOOLS = 200
MAX_FINDINGS = 5000
MAX_SERVERS_PER_TOOL = 200
MAX_REACHES_PER_SERVER = 500
MAX_SERVERS_TOTAL = 1000
MAX_REACHES_TOTAL = 5000
MAX_PATH_CHARS = 4096

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_WINDOWS_ABS = re.compile(r"^[A-Za-z]:[\\/]")

Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")]
HowSlug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,29}$")]
Fingerprint = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
# Set when the on-device AI lowered a finding (likely-example) or found it (ai-label).
AINote = Literal["likely-example", "ai-label"]
# Whether the on-device AI checks ran on this scan, and if not, why.
AIChecks = Literal[
    "on",
    "off-settings",
    "off-helper-missing",
    "off-not-supported",
    "off-apple-intelligence",
    "off-model-not-ready",
    "off-error",
]


def _clean_text(v: str) -> str:
    if _CONTROL.search(v):
        raise ValueError("must not contain control characters")
    return v


def _absolute_path(v: str) -> str:
    _clean_text(v)
    if not (v.startswith("/") or _WINDOWS_ABS.match(v)):
        raise ValueError("must be an absolute path")
    return v


class _Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class Reach(_Strict):
    path: str = Field(min_length=1, max_length=MAX_PATH_CHARS)
    write: bool
    how: HowSlug

    check_path = field_validator("path")(_absolute_path)


class Server(_Strict):
    name: str = Field(min_length=1, max_length=100)
    command: str = Field(default="", max_length=1000)
    reaches: list[Reach] = Field(default_factory=list, max_length=MAX_REACHES_PER_SERVER)
    egress: bool
    # The server runs through the DataShield MCP proxy (wave 2); None when the agent doesn't say.
    wrapped: bool | None = None

    check_name = field_validator("name", "command")(_clean_text)


class Tool(_Strict):
    id: Slug
    name: str = Field(min_length=1, max_length=200)
    config_path: str = Field(min_length=1, max_length=MAX_PATH_CHARS)
    servers: list[Server] = Field(default_factory=list, max_length=MAX_SERVERS_PER_TOOL)

    check_name = field_validator("name")(_clean_text)
    check_config_path = field_validator("config_path")(_absolute_path)


class Finding(_Strict):
    path: str = Field(min_length=1, max_length=MAX_PATH_CHARS)
    line: int = Field(ge=1, le=10_000_000)
    rule_id: Slug
    fingerprint: Fingerprint  # HMAC-SHA256 hex, never the value
    severity: Literal["high", "medium", "low"]
    ai_note: AINote | None = None

    check_path = field_validator("path")(_absolute_path)


class FindingsUpload(_Strict):
    schema_version: Literal[1, 2]
    batch_id: uuid.UUID
    scan_started_at: AwareDatetime
    scan_finished_at: AwareDatetime
    tools: list[Tool] = Field(max_length=MAX_TOOLS)
    findings: list[Finding] = Field(max_length=MAX_FINDINGS)
    complete: bool
    ai_checks: AIChecks | None = None

    @model_validator(mode="after")
    def _totals(self) -> "FindingsUpload":
        if self.schema_version == 1 and (
            self.ai_checks is not None or any(f.ai_note is not None for f in self.findings)
        ):
            raise ValueError("ai_checks and ai_note need schema_version 2")
        if self.scan_finished_at < self.scan_started_at:
            raise ValueError("scan_finished_at is before scan_started_at")
        servers = [s for t in self.tools for s in t.servers]
        if len(servers) > MAX_SERVERS_TOTAL:
            raise ValueError(f"at most {MAX_SERVERS_TOTAL} servers per batch")
        if sum(len(s.reaches) for s in servers) > MAX_REACHES_TOTAL:
            raise ValueError(f"at most {MAX_REACHES_TOTAL} reaches per batch")
        return self


class UploadCounts(BaseModel):
    tools: int = 0
    mcp_servers: int = 0
    folders: int = 0
    access_edges: int = 0
    files: int = 0
    findings: int = 0
    resolved_findings: int = 0
    resolved_access_edges: int = 0
    not_observed_assets: int = 0


class FindingsUploadResponse(BaseModel):
    batch_id: uuid.UUID
    status: Literal["accepted", "duplicate"]
    counts: UploadCounts
