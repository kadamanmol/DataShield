"""What a finding is about, and its fix filled in: from the stored finding, its asset and its
accessor, as plain values. Pure, so the unit tests run it without a database.

Device findings: secrets (the agent's rule slugs) are about a file; AI-001 / AI-004 about a
file, AI-002 / AI-003 about a folder reached by one server, AI-005 / AI-006 about a server.
Cloud findings (AWS-*): about the rule's subject (details.subject_kind, details.subject_arn).
Nothing returned here holds a secret value or a fingerprint.
"""

import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from app.remediation import catalog
from app.remediation.schemas import FixFinding, FixOut, FixSubject
from app.rules.catalog import RULES

CLOUD_PREFIX = "AWS-"
SEVERITIES = ("high", "medium", "low")


@dataclass
class FindingFacts:
    id: uuid.UUID
    rule_id: str
    severity: str
    status: str
    details: Mapping[str, Any] = field(default_factory=dict)
    # The finding's asset (file or folder on a device; bucket, database, ... in the cloud).
    asset_path: str | None = None  # display path, or the external key when paths are hashed
    asset_source_kind: str | None = None
    asset_source_id: uuid.UUID | None = None
    # The finding's accessor (an MCP server on a device; a user or role in the cloud).
    accessor_name: str | None = None
    accessor_product: str | None = None  # device MCP servers: the tool id
    accessor_source_kind: str | None = None
    accessor_source_id: uuid.UUID | None = None
    asset_display_path: str | None = None  # NULL with hashed paths: no agent command then


def is_cloud(rule_id: str) -> bool:
    return rule_id.startswith(CLOUD_PREFIX)


def _severity(raw: str) -> str:
    if raw == "critical":
        return "high"
    return raw if raw in SEVERITIES else "low"


def _uuid(raw: Any) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(raw)) if raw else None
    except ValueError:
        return None


def _title(f: FindingFacts) -> str:
    if is_cloud(f.rule_id):
        title = f.details.get("title")
        if isinstance(title, str) and title:
            return title
    elif f.rule_id in RULES:
        return RULES[f.rule_id].title
    entry = catalog.entry_for(f.rule_id)
    return entry.title if entry else f.rule_id


def _device_id(f: FindingFacts) -> uuid.UUID | None:
    if f.asset_source_kind == "device":
        return f.asset_source_id
    if f.accessor_source_kind == "device":
        return f.accessor_source_id
    return None


def subject_and_context(f: FindingFacts) -> tuple[FixSubject, dict[str, str | None]]:
    """The subject to show, and the values the fix's commands are filled in with."""
    d = f.details or {}
    if is_cloud(f.rule_id):
        arn = d.get("subject_arn") if isinstance(d.get("subject_arn"), str) else None
        kind = d.get("subject_kind") if isinstance(d.get("subject_kind"), str) else "account"
        subject = FixSubject(kind=kind, label=arn or f.rule_id, arn=arn)
        return subject, catalog.cloud_context(d)

    path = f.asset_path
    rule = RULES.get(f.rule_id)
    kind = rule.subject if rule else "file"
    if kind == "folder":
        ctx = catalog.device_context(
            f.rule_id,
            d,
            tool_id=f.accessor_product,
            server=f.accessor_name,
            folder=f.asset_display_path,
        )
        if f.asset_display_path is None:
            ctx["folder"] = None  # hashed paths: DataShield can't name the folder to narrow
        subject = FixSubject(
            kind="folder",
            label=path or "",
            path=path,
            tool_id=ctx["tool"],
            server=ctx["server"],
        )
        return subject, ctx
    if kind == "server":
        ctx = catalog.device_context(
            f.rule_id, d, tool_id=f.accessor_product, server=f.accessor_name
        )
        label = f"{ctx['tool'] or ''}/{ctx['server'] or ''}"
        subject = FixSubject(kind="server", label=label, tool_id=ctx["tool"], server=ctx["server"])
        return subject, ctx
    ctx = catalog.device_context(f.rule_id, d)
    subject = FixSubject(
        kind="file",
        label=path or "",
        path=path,
        tool_id=ctx["tool"] if rule else None,
        server=ctx["server"] if rule else None,
    )
    return subject, ctx


def summarize(f: FindingFacts) -> tuple[FixFinding, FixOut]:
    subject, ctx = subject_and_context(f)
    cloud = is_cloud(f.rule_id)
    fix = catalog.fix_for(f.rule_id, ctx)
    finding = FixFinding(
        id=f.id,
        rule_id=f.rule_id,
        title=_title(f),
        severity=_severity(f.severity),
        status=f.status if f.status in ("open", "resolved", "suppressed") else "open",
        subject=subject,
        source="cloud" if cloud else "device",
        device_id=None if cloud else _device_id(f),
        cloud_account_id=_uuid(f.details.get("cloud_account_id")) if cloud else None,
    )
    out = FixOut(
        steps=fix.steps,
        # A device command on a device finding only, AWS commands on a cloud finding only.
        agent_command=None if cloud else fix.agent_command,
        cloud_commands=fix.cloud_commands if cloud else [],
        verify="next_scan",
    )
    return finding, out
