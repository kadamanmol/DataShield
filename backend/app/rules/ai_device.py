"""AI device rules engine (rules file ai_device_v1.json, rules AI-001 to AI-004).

Runs on the STORED exposure model of one device, in the upload's transaction, right after the
upload is applied (app.devices.findings_service.ingest). It reads the model exactly as the
exposure page does (app.exposure.queries.load_device_model and DeviceGraph), so a risk always
matches what the page shows, and writes risk findings into the findings table:

  AI-001  secret file readable by a tool that can't send data out      asset = file
  AI-002  a server reaches the home folder, /Users or /                 asset = folder, accessor = server
  AI-003  a server can write to a folder holding >= 1 open secret       asset = folder, accessor = server
  AI-004  secret file readable by a tool that can send data out         asset = file

AI-004 replaces AI-001 for the same file: one finding per file, listing every tool that reaches
it. details hold the evidence shown by the API: rule ids, lines, severities, tools and paths,
never a fingerprint or a secret value.

Lifecycle, like secret findings: upserted on dedup_key (sha256 of device id + rule id +
subject), so a rescan moves last_seen_at and a resolved risk that comes back reopens. When a
file moves between AI-001 and AI-004 the other one is resolved at once. A complete upload
resolves every open risk of the device that was not produced this time. Only AI-* rows are
touched here; secret findings are left to the ingest, and AI-005 / AI-006 (local MCP proxy
events, app.rules.ai_mcp_engine) are left to their own engine.
"""

import hashlib
import re
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import and_, case, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.exposure.models import Asset, Finding
from app.exposure.queries import (
    SEVERITY_RANK,
    SOURCE_KIND,
    DeviceGraph,
    load_device_model,
    severity_of,
    upload_times,
)
from app.rules import ai_mcp
from app.rules.catalog import RULES, VERSION, is_risk

# The severity logic each rule names in the rules file; the file and the engines must agree.
SEVERITY_LOGIC = {
    "AI-001": "highest_open_secret",
    "AI-002": "medium_high_if_tool_egress",
    "AI-003": "medium_high_if_high_secret",
    "AI-004": "high_medium_if_all_secrets_low",
}
# This engine's rules. AI-005 / AI-006 (MCP proxy events) are app.rules.ai_mcp_engine's.
DEVICE_RULES = tuple(SEVERITY_LOGIC)
if {r.id: r.severity for r in RULES.values()} != {**SEVERITY_LOGIC, **ai_mcp.SEVERITY_LOGIC}:
    raise RuntimeError("ai_device_v1.json does not match the rules engines")

# The user's whole home folder, /Users or / (AI-002).
HOME_FOLDER = re.compile(r"^(/|/Users/?|/Users/[^/]+/?|/home/[^/]+/?)$")


@dataclass
class RiskRow:
    rule_id: str
    severity: str
    asset_id: uuid.UUID
    accessor_id: uuid.UUID | None
    subject: str  # dedup subject: file asset id, or server accessor id + folder asset id
    details: dict[str, Any]


@dataclass
class RiskCounts:
    risks: int = 0  # risks that hold after this upload
    resolved_risks: int = 0
    by_rule: dict[str, int] = field(default_factory=dict)


def risk_key(device_id: uuid.UUID, rule_id: str, subject: str) -> str:
    return hashlib.sha256(f"device:{device_id}\x00{rule_id}\x00{subject}".encode()).hexdigest()


def is_home_folder(path: str) -> bool:
    return HOME_FOLDER.match(path) is not None


def _worst(severities: list[str]) -> str:
    return min(severities, key=lambda s: SEVERITY_RANK[s])


# ---------------------------------------------------------------- the rules


def compute_risks(model: Any, graph: DeviceGraph) -> list[RiskRow]:
    """Every risk that holds on the device model (open secret findings only).

    Only medium and high findings count: low ones are test values, examples the on-device AI
    judged likely fake, or hints such as a file's name, and shouldn't raise a risk.
    """
    # Open medium and high secrets grouped by file.
    files: dict[uuid.UUID, dict[str, Any]] = {}
    for row in model.findings:
        if row.status != "open" or is_risk(row.rule_id) or severity_of(row.severity) == "low":
            continue
        f = files.setdefault(
            row.asset_id, {"path": row.path, "parent_id": row.parent_id, "secrets": []}
        )
        f["secrets"].append(
            {"rule_id": row.rule_id, "line": row.line, "severity": severity_of(row.severity)}
        )

    risks: list[RiskRow] = []
    secrets_per_folder: dict[uuid.UUID, int] = defaultdict(int)
    high_in_folder: set[uuid.UUID] = set()
    for asset_id, f in files.items():
        secrets = sorted(
            f["secrets"],
            key=lambda s: (SEVERITY_RANK[s["severity"]], s["line"] or 0, s["rule_id"]),
        )
        severities = [s["severity"] for s in secrets]
        over = graph.folders_over(f["path"], f["parent_id"])
        for folder_id in over:
            secrets_per_folder[folder_id] += len(secrets)
            if "high" in severities:
                high_in_folder.add(folder_id)
        reachable_by = graph.reachable_by(over)
        if not reachable_by:
            continue
        evidence = {
            "secrets": secrets,
            "reachable_by": [r.model_dump() for r in reachable_by],
        }
        if any(r.tool_egress for r in reachable_by):
            sev = "medium" if all(s == "low" for s in severities) else "high"
            risks.append(RiskRow("AI-004", sev, asset_id, None, str(asset_id), evidence))
        else:
            risks.append(
                RiskRow("AI-001", _worst(severities), asset_id, None, str(asset_id), evidence)
            )

    # Folder rules: one per (server, folder); a server's edges to one folder are merged.
    for server in graph.listed:
        by_folder: dict[uuid.UUID, dict[str, Any]] = {}
        for e in server.edges:
            reach = by_folder.setdefault(
                e.folder_id, {"path": e.folder_path, "write": False, "how": set()}
            )
            reach["write"] |= e.write
            reach["how"].add(e.how)
        tool_egress = graph.tool_out[server.tool_id]
        for folder_id, reach in by_folder.items():
            open_secrets = secrets_per_folder.get(folder_id, 0)
            evidence = {
                "tool_id": server.tool_id,
                "server": server.name,
                "folder_path": reach["path"],
                "write": reach["write"],
                "egress": tool_egress,
                "how": ", ".join(sorted(reach["how"])),
                "open_secrets": open_secrets,
            }
            subject = f"{server.id}\x00{folder_id}"
            if is_home_folder(reach["path"]):
                sev = "high" if tool_egress else "medium"
                risks.append(RiskRow("AI-002", sev, folder_id, server.id, subject, evidence))
            if reach["write"] and open_secrets > 0:
                sev = "high" if folder_id in high_in_folder else "medium"
                risks.append(RiskRow("AI-003", sev, folder_id, server.id, subject, evidence))
    return risks


# ---------------------------------------------------------------- storing them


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
    db: Session, organization_id: uuid.UUID, device_id: uuid.UUID, *, complete: bool
) -> RiskCounts:
    """Evaluate the rules for one device and store the result. Does NOT commit."""
    _, cutoff = upload_times(db, organization_id, [device_id]).get(device_id, (None, None))
    model = load_device_model(db, organization_id, device_id, ("open",), cutoff)
    graph = DeviceGraph.build(model.accessors, model.edges, model.cutoff)
    risks = compute_risks(model, graph)

    rows = sorted(
        (
            {
                "organization_id": organization_id,
                "rule_id": r.rule_id,
                "rule_version": VERSION,
                "severity": r.severity,
                "status": "open",
                "asset_id": r.asset_id,
                "accessor_id": r.accessor_id,
                "details": r.details,
                "dedup_key": risk_key(device_id, r.rule_id, r.subject),
            }
            for r in risks
        ),
        key=lambda row: row["dedup_key"],
    )
    produced = _upsert(db, rows)

    device_assets = select(Asset.id).where(
        Asset.organization_id == organization_id,
        Asset.source_kind == SOURCE_KIND,
        Asset.source_id == device_id,
    )
    stale = [
        Finding.organization_id == organization_id,
        Finding.status == "open",
        Finding.rule_id.in_(DEVICE_RULES),  # MCP proxy risks resolve on their own events
        Finding.asset_id.in_(device_assets),
        Finding.id.not_in(produced),
    ]
    if not complete:
        # A partial upload resolves only the AI-001 / AI-004 twin of a file that moved over.
        files = {rule: [r.asset_id for r in risks if r.rule_id == rule] for rule in DEVICE_RULES}
        stale.append(
            or_(
                and_(Finding.rule_id == "AI-001", Finding.asset_id.in_(files["AI-004"])),
                and_(Finding.rule_id == "AI-004", Finding.asset_id.in_(files["AI-001"])),
            )
        )
    resolved = db.execute(
        update(Finding)
        .where(*stale)
        .values(status="resolved", resolved_at=func.now())
        .returning(Finding.id)
    ).all()

    by_rule: dict[str, int] = defaultdict(int)
    for r in risks:
        by_rule[r.rule_id] += 1
    return RiskCounts(risks=len(risks), resolved_risks=len(resolved), by_rule=dict(by_rule))
