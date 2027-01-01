"""Request and response models of the fix-it API (wave 3 contract, F1).

Nothing here carries a secret value or a fingerprint: a finding is shown by its rule, title,
severity, status and subject (a path, a tool and server, or an ARN); an access key by its last
4 characters only.
"""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

State = Literal["open", "in_progress", "fixed_pending_verify", "verified", "dismissed"]
DismissReason = Literal["accepted_risk", "false_positive", "other"]
Source = Literal["device", "cloud"]
EventKind = Literal["created", "updated", "verified", "reopened"]


class UserRef(BaseModel):
    id: uuid.UUID
    email: str


class FixSubject(BaseModel):
    """What the finding is about.

    kind: device findings "file" | "folder" | "server"; cloud findings the rule's subject kind
    ("bucket", "user", "role", "account", "database", "key", "trail", ...).
    label: the text to show: a path, "<tool id>/<server>", or an ARN.
    """

    kind: str
    label: str
    path: str | None = None  # file and folder subjects
    tool_id: str | None = None  # folder and server subjects (and file risks: the fix's server)
    server: str | None = None
    arn: str | None = None  # cloud subjects


class FixFinding(BaseModel):
    id: uuid.UUID
    rule_id: str
    title: str
    severity: Literal["high", "medium", "low"]
    status: Literal["open", "resolved", "suppressed"]
    subject: FixSubject
    source: Source
    device_id: uuid.UUID | None = None  # device findings: the device page to link to
    cloud_account_id: uuid.UUID | None = None  # cloud findings: the account page to link to


class FixOut(BaseModel):
    steps: list[str]
    agent_command: str | None  # device findings only; the user runs it on the computer
    cloud_commands: list[str]  # cloud findings only; "run it yourself"
    verify: Literal["next_scan"]


class RemediationOut(BaseModel):
    id: uuid.UUID
    finding_id: uuid.UUID
    state: State
    assignee: UserRef | None
    note: str | None
    dismissed_reason: DismissReason | None
    created_at: datetime
    updated_at: datetime
    verified_at: datetime | None


class FindingFix(BaseModel):
    finding: FixFinding
    fix: FixOut
    remediation: RemediationOut | None


class RemediationUpdate(BaseModel):
    """PUT body. Every field is optional; a field left out is left alone, and
    assignee_user_id null (sent explicitly) unassigns."""

    model_config = ConfigDict(extra="forbid")

    state: State | None = None
    assignee_user_id: uuid.UUID | None = None
    note: str | None = Field(default=None, max_length=2000)
    dismissed_reason: DismissReason | None = None


class RemediationItem(RemediationOut):
    """A Fix queue row: the remediation and a summary of its finding."""

    finding: FixFinding


class StateCounts(BaseModel):
    open: int = 0
    in_progress: int = 0
    fixed_pending_verify: int = 0
    verified: int = 0
    dismissed: int = 0


class RemediationList(BaseModel):
    items: list[RemediationItem]
    # Over the assignee and source filters, every state (the state filter narrows items only).
    counts: StateCounts


class RemediationEventOut(BaseModel):
    id: uuid.UUID
    at: datetime
    actor: UserRef | None  # None: a scan
    kind: EventKind
    from_state: State | None  # None on "created"
    to_state: State
    note: str | None  # the note set by this change, if it set one
    assignee_changed: bool
    assignee: UserRef | None  # the new assignee when assignee_changed
    dismissed_reason: DismissReason | None
