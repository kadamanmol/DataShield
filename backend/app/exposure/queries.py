"""Read side of the device exposure model: which AI tools reach which folders, which secret
findings they can reach, and the risk findings (AI-* rules) built on top of both.

How the upload (app.devices.findings_service) stores a device, and how this module reads it:

  tool          accessor, accessor_type "ai_tool", product = tool id, source_id = device id
  MCP server    accessor, accessor_type "mcp_server", product = its tool's id,
                can_send_out = the server's own egress (NULL on rows from before 0004)
  reach         access edge server -> folder asset; evidence_kind = how, can_write = write,
                can_send_out = the server's egress; resolved_at NULL = currently observed
  finding       finding on a file asset; the file's parent_asset_id is the deepest reached
                folder above it; details hold line + fingerprint (the fingerprint is never read)
  risk          finding with rule_id "AI-*" (app.rules.ai_device), on a file asset (AI-001,
                AI-004) or a folder asset with the server as accessor (AI-002, AI-003);
                details hold the evidence shown by the API (no fingerprints, no values)
  MCP risk      finding with rule_id AI-005 / AI-006 (app.rules.ai_mcp_engine), no asset,
                the MCP server as accessor; details hold counts and times of proxy events
  upload        device_upload_batches row; received_at is the time of the upload

Rules used here:
- Current tools/servers: accessors whose last_seen_at is at or after the device's latest
  complete upload (the upload sets both to the same transaction time), or every accessor if
  no complete upload exists yet. A server with an open edge is always listed.
- Reaches and folders: open access edges only (resolved_at IS NULL).
- reachable_by of a finding: the open edges whose folder asset is the file's parent folder
  (parent_asset_id) or any other folder asset of the same device whose path contains the
  file's path. One entry per (tool, server); write and egress are OR-ed over its edges.
- Egress: a server's egress is its own can_send_out (edges as fallback for old rows). A tool's
  egress is true when any of its listed servers can send data out. tool_egress on reachable_by
  says the tool that reads the file could also send it out through any of its servers, which is
  the real exfiltration risk: one server reads the secret, another (e.g. fetch) sends it.
- A reach's open_findings: open findings whose file lies under that folder by the same rule.
- "findings" and every secret count cover secret findings only; risk findings are listed and
  counted separately ("risks", open_risks, risks_by_severity).
- Paths are the display paths stored at upload; with hashed paths (display_path NULL) the
  asset's external key stands in and folder containment falls back to parent_asset_id.
- Severity "critical" (not produced by devices today) is reported as "high"; suppressed
  findings are never listed.
- remediation_state of a finding or risk: the state of its fix (app.remediation), or None.

The rules engine (app.rules.ai_device) reads the same model through load_device_model and
DeviceGraph, so the page and the risks always agree on who reaches what.

Every function takes a session whose tenant context is already set (RLS) and also filters by
organization id explicitly. Each request runs a fixed handful of queries, whatever the size.
"""

import ntpath
import posixpath
import uuid
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import Integer, Subquery, and_, case, func, or_, select, union_all
from sqlalchemy.orm import Session, aliased

from app.common.pagination import Page, bad_cursor, keyset
from app.devices.models import Device
from app.devices.upload_models import DeviceUploadBatch
from app.exposure.models import AccessEdge, Accessor, Asset, Finding
from app.exposure.schemas import (
    DeviceExposure,
    DeviceExposureRow,
    DeviceInfo,
    ExposureSummary,
    FileEvidence,
    FindingOut,
    FolderEvidence,
    McpEvidence,
    ReachableBy,
    ReachOut,
    RiskOut,
    RiskSubject,
    ServerOut,
    SeverityCounts,
    ToolOut,
)
from app.remediation.service import states_for
from app.rules.catalog import RISK_PREFIX, RULES, is_risk

SOURCE_KIND = "device"
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
STATUS_FILTER = {"open": ("open",), "resolved": ("resolved",), "all": ("open", "resolved")}


def severity_of(raw: str) -> str:
    return "high" if raw == "critical" else raw


def _ancestors(path: str) -> Iterator[str]:
    """Every folder above path, nearest first (POSIX or Windows, as at upload)."""
    dirname = posixpath.dirname if path.startswith("/") else ntpath.dirname
    current = path
    while True:
        parent = dirname(current)
        if not parent or parent == current:
            return
        yield parent
        current = parent


def shown(display_path: str | None, external_key: str) -> str:
    return display_path if display_path is not None else external_key


def _counts(by_sev: dict[str, int]) -> SeverityCounts:
    return SeverityCounts(**{k: by_sev.get(k, 0) for k in SEVERITY_RANK})


# ---------------------------------------------------------------- shared pieces


def upload_times(db: Session, org_id: uuid.UUID, device_ids: list[uuid.UUID] | None):
    """device id -> (last upload, last complete upload)."""
    stmt = (
        select(
            DeviceUploadBatch.device_id,
            func.max(DeviceUploadBatch.received_at),
            func.max(DeviceUploadBatch.received_at).filter(DeviceUploadBatch.complete),
        )
        .where(DeviceUploadBatch.organization_id == org_id)
        .group_by(DeviceUploadBatch.device_id)
    )
    if device_ids is not None:
        stmt = stmt.where(DeviceUploadBatch.device_id.in_(device_ids))
    return {d: (last, complete) for d, last, complete in db.execute(stmt).all()}


def _is_current(last_seen_at: datetime, cutoff: datetime | None) -> bool:
    return cutoff is None or last_seen_at >= cutoff


# ---------------------------------------------------------------- list of devices


HIGH = ("high", "critical")  # critical counts as high, see severity_of


def _open_findings(
    org_id: uuid.UUID,
    device_ids: list[uuid.UUID] | None = None,
    severities: tuple[str, ...] | None = None,
) -> Subquery:
    """Open findings as (owner, is_risk, severity): secret and risk findings, split by rule id.
    The owner is the device of the finding's asset, or (MCP proxy risks, no asset) of its
    accessor."""
    parts = []
    for source, link in (
        (Asset, Asset.id == Finding.asset_id),
        (Accessor, and_(Accessor.id == Finding.accessor_id, Finding.asset_id.is_(None))),
    ):
        stmt = (
            select(
                source.source_id.label("owner"),
                Finding.rule_id.startswith(RISK_PREFIX, autoescape=True).label("is_risk"),
                Finding.severity.label("severity"),
            )
            .select_from(Finding)
            .join(source, link)
            .where(
                Finding.organization_id == org_id,
                Finding.status == "open",
                source.organization_id == org_id,
                source.source_kind == SOURCE_KIND,
            )
        )
        if device_ids is not None:
            stmt = stmt.where(source.source_id.in_(device_ids))
        if severities is not None:
            stmt = stmt.where(Finding.severity.in_(severities))
        parts.append(stmt)
    return union_all(*parts).subquery()


def _device_page(db: Session, org_id: uuid.UUID, page: Page) -> list[Device]:
    """One page of devices: most open high risks, most open high findings, name, id.

    The counts are live, so the database ranks the devices on every page with one pass over
    the open high findings; only the page's devices are loaded. The cursor holds the two counts
    and the id. The name is read back from the device, so it never shows up in a URL.
    """
    high = _open_findings(org_id, severities=HIGH)
    ranks = (
        select(
            high.c.owner,
            func.count().filter(high.c.is_risk).label("risks"),
            func.count().filter(~high.c.is_risk).label("findings"),
        )
        .group_by(high.c.owner)
        .subquery()
    )
    # Negated, so that the whole key sorts one way. "C" sorts names by code point.
    risks = -func.coalesce(ranks.c.risks, 0)
    findings = -func.coalesce(ranks.c.findings, 0)
    scope = f"exposure-devices:{org_id}"
    after = page.after(scope, (int, int, uuid.UUID))
    if after is not None:
        name = db.execute(
            select(Device.name).where(Device.id == after[2], Device.organization_id == org_id)
        ).scalar_one_or_none()
        if name is None:
            raise bad_cursor()
        after = (after[0], after[1], name, after[2])
    stmt = keyset(
        select(Device, risks.label("risks"), findings.label("findings"))
        .outerjoin(ranks, ranks.c.owner == Device.id)
        .where(Device.organization_id == org_id),
        (risks, findings, Device.name.collate("C"), Device.id),
        after,
    ).limit(page.limit + 1)
    rows = page.cut(scope, db.execute(stmt).all(), lambda r: (r.risks, r.findings, r.Device.id))
    return [r.Device for r in rows]


def list_device_exposure(db: Session, org_id: uuid.UUID, page: Page) -> list[DeviceExposureRow]:
    devices = _device_page(db, org_id, page)
    if not devices:
        return []
    ids = [d.id for d in devices]
    uploads = upload_times(db, org_id, ids)

    tools: dict[uuid.UUID, int] = defaultdict(int)
    for source_id, last_seen_at in db.execute(
        select(Accessor.source_id, Accessor.last_seen_at).where(
            Accessor.organization_id == org_id,
            Accessor.source_kind == SOURCE_KIND,
            Accessor.source_id.in_(ids),
            Accessor.accessor_type == "ai_tool",
        )
    ).all():
        if _is_current(last_seen_at, uploads.get(source_id, (None, None))[1]):
            tools[source_id] += 1

    folders = dict(
        db.execute(
            select(Asset.source_id, func.count(func.distinct(Asset.id)))
            .join(AccessEdge, AccessEdge.asset_id == Asset.id)
            .where(
                Asset.organization_id == org_id,
                Asset.source_kind == SOURCE_KIND,
                Asset.source_id.in_(ids),
                AccessEdge.organization_id == org_id,
                AccessEdge.resolved_at.is_(None),
            )
            .group_by(Asset.source_id)
        ).all()
    )

    by_sev: dict[uuid.UUID, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    risks_by_sev: dict[uuid.UUID, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    f = _open_findings(org_id, ids)
    for source_id, is_risk_row, severity, n in db.execute(
        select(f.c.owner, f.c.is_risk, f.c.severity, func.count()).group_by(
            f.c.owner, f.c.is_risk, f.c.severity
        )
    ).all():
        (risks_by_sev if is_risk_row else by_sev)[source_id][severity_of(severity)] += n

    return [
        DeviceExposureRow(
            device_id=d.id,
            name=d.name,
            platform=d.platform,
            status=d.status,
            last_seen_at=d.last_seen_at,
            last_upload_at=uploads.get(d.id, (None, None))[0],
            tools=tools.get(d.id, 0),
            folders=folders.get(d.id, 0),
            open_findings=sum(by_sev[d.id].values()),
            by_severity=_counts(by_sev[d.id]),
            open_risks=sum(risks_by_sev[d.id].values()),
            risks_by_severity=_counts(risks_by_sev[d.id]),
        )
        for d in devices
    ]


# ---------------------------------------------------------------- the device model


@dataclass
class _Edge:
    accessor_id: uuid.UUID
    folder_id: uuid.UUID
    folder_path: str
    write: bool
    egress: bool
    how: str


@dataclass
class _Server:
    id: uuid.UUID
    tool_id: str
    name: str
    can_send_out: bool | None = None
    edges: list[_Edge] = field(default_factory=list)

    @property
    def egress(self) -> bool:
        """The server's own flag; older rows without one fall back to their edges."""
        if self.can_send_out is not None:
            return self.can_send_out
        return any(e.egress for e in self.edges)


@dataclass
class DeviceModel:
    """The raw rows of one device, as the page and the rules engine both read them."""

    cutoff: datetime | None
    accessors: Sequence[Any]
    edges: list[_Edge]
    findings: Sequence[Any]  # secret findings and risk findings, split with is_risk(rule_id)


def load_device_model(
    db: Session,
    org_id: uuid.UUID,
    device_id: uuid.UUID,
    statuses: Iterable[str],
    cutoff: datetime | None,
) -> DeviceModel:
    """Three fixed queries: accessors, open edges, and findings with the given statuses."""
    scope = (Accessor.organization_id == org_id, Accessor.source_kind == SOURCE_KIND)

    # 1. Tools and servers of this device.
    accessors = db.execute(
        select(
            Accessor.id,
            Accessor.accessor_type,
            Accessor.name,
            Accessor.product,
            Accessor.last_seen_at,
            Accessor.can_send_out,
        ).where(*scope, Accessor.source_id == device_id)
    ).all()

    # 2. Open edges: server -> folder.
    edge_rows = db.execute(
        select(
            AccessEdge.accessor_id,
            AccessEdge.can_write,
            AccessEdge.can_send_out,
            AccessEdge.evidence_kind,
            Asset.id,
            Asset.display_path,
            Asset.external_key,
        )
        .join(Accessor, Accessor.id == AccessEdge.accessor_id)
        .join(Asset, Asset.id == AccessEdge.asset_id)
        .where(*scope, Accessor.source_id == device_id, AccessEdge.resolved_at.is_(None))
    ).all()
    edges = [
        _Edge(acc, folder_id, shown(path, key), write, bool(egress), how)
        for acc, write, egress, how, folder_id, path, key in edge_rows
    ]

    # 3. Findings of both kinds on this device's assets (files, and folders for AI-002/003),
    # and risks on this device's MCP servers without an asset (AI-005/006, MCP proxy events).
    # Only risk rows bring their details back: a secret's fingerprint never leaves the database.
    parent = aliased(Asset)
    risk = Finding.rule_id.startswith(RISK_PREFIX, autoescape=True)
    device_accessors = select(Accessor.id).where(*scope, Accessor.source_id == device_id)
    findings = db.execute(
        select(
            Finding.id.label("id"),
            Finding.rule_id.label("rule_id"),
            Finding.severity.label("severity"),
            Finding.status.label("status"),
            Finding.first_seen_at.label("first_seen_at"),
            Finding.last_seen_at.label("last_seen_at"),
            Finding.details["line"].astext.cast(Integer).label("line"),
            Finding.details["ai_note"].astext.label("ai_note"),
            case((risk, Finding.details), else_=None).label("risk_details"),
            Finding.accessor_id.label("accessor_id"),
            Asset.id.label("asset_id"),
            Asset.display_path.label("path"),
            Asset.external_key.label("key"),
            parent.id.label("parent_id"),
            parent.display_path.label("parent_path"),
            parent.external_key.label("parent_key"),
        )
        .select_from(Finding)
        .outerjoin(Asset, and_(Asset.id == Finding.asset_id, Asset.organization_id == org_id))
        .outerjoin(
            parent,
            and_(parent.id == Asset.parent_asset_id, parent.organization_id == org_id),
        )
        .where(
            Finding.organization_id == org_id,
            Finding.status.in_(sorted(set(statuses))),
            or_(
                and_(Asset.source_kind == SOURCE_KIND, Asset.source_id == device_id),
                and_(
                    Finding.asset_id.is_(None),
                    risk,
                    Finding.accessor_id.in_(device_accessors),
                ),
            ),
        )
    ).all()
    return DeviceModel(cutoff, accessors, edges, findings)


@dataclass
class DeviceGraph:
    """Who reaches what on one device: listed tools and servers, their open edges, and folder
    containment. Shared by the exposure page and the rules engine."""

    tool_names: dict[str, str]
    servers: dict[uuid.UUID, _Server]  # every MCP server accessor of the device
    listed: list[_Server]  # current ones, plus any with an open edge
    tool_out: dict[str, bool]
    folder_by_path: dict[str, uuid.UUID]
    edges_by_folder: dict[uuid.UUID, list[tuple[_Server, _Edge]]]

    @classmethod
    def build(cls, accessors: Sequence[Any], edges: list[_Edge], cutoff: datetime | None):
        tool_names: dict[str, str] = {}
        servers: dict[uuid.UUID, _Server] = {}
        for acc_id, acc_type, name, product, last_seen_at, can_send_out in accessors:
            tool_id = product or ""
            if acc_type == "ai_tool" and _is_current(last_seen_at, cutoff):
                tool_names[tool_id] = name
            elif acc_type == "mcp_server":
                servers[acc_id] = _Server(acc_id, tool_id, name, can_send_out)
        for e in edges:
            if e.accessor_id in servers:
                servers[e.accessor_id].edges.append(e)
        current = {a[0] for a in accessors if a[1] == "mcp_server" and _is_current(a[4], cutoff)}
        listed = [s for s in servers.values() if s.id in current or s.edges]
        for s in listed:
            tool_names.setdefault(s.tool_id, s.tool_id)  # a server always shows under its tool

        folder_by_path = {e.folder_path: e.folder_id for s in listed for e in s.edges}
        edges_by_folder: dict[uuid.UUID, list[tuple[_Server, _Edge]]] = defaultdict(list)
        for s in listed:
            for e in s.edges:
                edges_by_folder[e.folder_id].append((s, e))
        tool_out: dict[str, bool] = defaultdict(bool)
        for s in listed:
            tool_out[s.tool_id] |= s.egress
        return cls(tool_names, servers, listed, tool_out, folder_by_path, edges_by_folder)

    def folders_over(self, path: str | None, parent_id: uuid.UUID | None) -> set[uuid.UUID]:
        """Reached folders that contain the file: by path, and by its stored parent."""
        found = {self.folder_by_path[p] for p in _ancestors(path or "") if p in self.folder_by_path}
        if parent_id is not None and parent_id in self.edges_by_folder:
            found.add(parent_id)
        return found

    def reachable_by(self, folder_ids: Iterable[uuid.UUID]) -> list[ReachableBy]:
        """One entry per (tool, server) over the given folders; write and egress OR-ed."""
        reach: dict[tuple[str, str], list[bool]] = {}
        for folder_id in folder_ids:
            for s, e in self.edges_by_folder.get(folder_id, []):
                flags = reach.setdefault((s.tool_id, s.name), [False, False])
                flags[0] |= e.write
                flags[1] |= e.egress
        return [
            ReachableBy(tool_id=t, server=n, write=w, egress=g, tool_egress=g or self.tool_out[t])
            for (t, n), (w, g) in sorted(reach.items())
        ]


# ---------------------------------------------------------------- one device


def device_exposure(
    db: Session, org_id: uuid.UUID, device_id: uuid.UUID, status: str
) -> DeviceExposure | None:
    device = db.execute(
        select(Device).where(Device.id == device_id, Device.organization_id == org_id)
    ).scalar_one_or_none()
    if device is None:
        return None
    last_upload, cutoff = upload_times(db, org_id, [device.id]).get(device.id, (None, None))
    # Open ones always (for the counts), plus whatever the filter asks for.
    wanted = set(STATUS_FILTER[status]) | {"open"}
    model = load_device_model(db, org_id, device.id, wanted, cutoff)
    out = _assemble(device, last_upload, model, status)
    fixes = states_for(db, org_id, [f.id for f in out.findings] + [r.id for r in out.risks])
    for item in (*out.findings, *out.risks):
        item.remediation_state = fixes.get(item.id)
    out.ai_checks = db.execute(
        select(DeviceUploadBatch.counts["ai_checks"].astext)
        .where(
            DeviceUploadBatch.organization_id == org_id, DeviceUploadBatch.device_id == device.id
        )
        .order_by(DeviceUploadBatch.received_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    return out


def _risk_out(row: Any, graph: DeviceGraph) -> RiskOut:
    rule = RULES[row.rule_id]
    details = row.risk_details or {}
    if rule.subject == "server":
        evidence_mcp = McpEvidence.model_validate(details)
        server = graph.servers.get(row.accessor_id)
        tool_id = server.tool_id if server else evidence_mcp.tool_id
        name = server.name if server else evidence_mcp.server
        return RiskOut(
            id=row.id,
            rule_id=row.rule_id,
            title=rule.title,
            severity=severity_of(row.severity),
            status=row.status,
            fix=rule.fix,
            first_seen_at=row.first_seen_at,
            last_seen_at=row.last_seen_at,
            subject=RiskSubject(
                kind="server", path=f"{tool_id}/{name}", tool_id=tool_id, server=name
            ),
            evidence=evidence_mcp,
        )
    path = shown(row.path, row.key)
    if rule.subject == "file":
        subject = RiskSubject(kind="file", path=path)
        evidence: FileEvidence | FolderEvidence = FileEvidence.model_validate(details)
    else:
        evidence = FolderEvidence.model_validate(details)
        server = graph.servers.get(row.accessor_id)
        subject = RiskSubject(
            kind="folder",
            path=path,
            tool_id=server.tool_id if server else evidence.tool_id,
            server=server.name if server else evidence.server,
        )
    return RiskOut(
        id=row.id,
        rule_id=row.rule_id,
        title=rule.title,
        severity=severity_of(row.severity),
        status=row.status,
        fix=rule.fix,
        first_seen_at=row.first_seen_at,
        last_seen_at=row.last_seen_at,
        subject=subject,
        evidence=evidence,
    )


def _assemble(
    device: Device, last_upload: datetime | None, model: DeviceModel, status: str
) -> DeviceExposure:
    graph = DeviceGraph.build(model.accessors, model.edges, model.cutoff)

    open_per_folder: dict[uuid.UUID, int] = defaultdict(int)
    by_sev: dict[str, int] = defaultdict(int)
    risks_by_sev: dict[str, int] = defaultdict(int)
    wanted = set(STATUS_FILTER[status])
    findings: list[FindingOut] = []
    risks: list[RiskOut] = []
    for row in model.findings:
        sev = severity_of(row.severity)
        if is_risk(row.rule_id):
            if row.rule_id not in RULES:
                continue  # a rule this server does not know (newer ruleset): not shown
            if row.status == "open":
                risks_by_sev[sev] += 1
            if row.status in wanted:
                risks.append(_risk_out(row, graph))
            continue
        over = graph.folders_over(row.path, row.parent_id)
        if row.status == "open":
            by_sev[sev] += 1
            for folder_id in over:
                open_per_folder[folder_id] += 1
        if row.status not in wanted:
            continue
        findings.append(
            FindingOut(
                id=row.id,
                rule_id=row.rule_id,
                severity=sev,
                path=shown(row.path, row.key),
                line=row.line,
                folder_path=None
                if row.parent_id is None
                else shown(row.parent_path, row.parent_key),
                status=row.status,
                ai_note=row.ai_note if row.ai_note in ("likely-example", "ai-label") else None,
                first_seen_at=row.first_seen_at,
                last_seen_at=row.last_seen_at,
                reachable_by=graph.reachable_by(over),
            )
        )
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.path, f.line or 0, str(f.id)))
    risks.sort(
        key=lambda r: (
            SEVERITY_RANK[r.severity],
            r.rule_id,
            r.subject.path,
            r.subject.tool_id or "",
            r.subject.server or "",
            str(r.id),
        )
    )

    tools = []
    for tool_id, name in graph.tool_names.items():
        tool_servers = [s for s in graph.listed if s.tool_id == tool_id]
        tools.append(
            ToolOut(
                tool_id=tool_id,
                name=name,
                egress=graph.tool_out[tool_id],
                servers=[
                    ServerOut(
                        name=s.name,
                        egress=s.egress,
                        reaches=[
                            ReachOut(
                                folder_path=e.folder_path,
                                write=e.write,
                                how=e.how,
                                open_findings=open_per_folder.get(e.folder_id, 0),
                            )
                            for e in sorted(s.edges, key=lambda e: (e.folder_path, e.how))
                        ],
                    )
                    for s in sorted(tool_servers, key=lambda s: (s.name, str(s.id)))
                ],
            )
        )
    tools.sort(key=lambda t: (t.name, t.tool_id))

    return DeviceExposure(
        device=DeviceInfo(
            id=device.id,
            name=device.name,
            platform=device.platform,
            status=device.status,
            last_seen_at=device.last_seen_at,
            last_upload_at=last_upload,
        ),
        summary=ExposureSummary(
            tools=len(tools),
            folders=len(graph.edges_by_folder),
            open_findings=sum(by_sev.values()),
            by_severity=_counts(by_sev),
            open_risks=sum(risks_by_sev.values()),
            risks_by_severity=_counts(risks_by_sev),
        ),
        tools=tools,
        findings=findings,
        risks=risks,
    )
