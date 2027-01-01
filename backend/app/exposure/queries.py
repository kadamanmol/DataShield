"""Read side of the device exposure model: which AI tools reach which folders, and which
findings they can reach.

How the upload (app.devices.findings_service) stores a device, and how this module reads it:

  tool          accessor, accessor_type "ai_tool", product = tool id, source_id = device id
  MCP server    accessor, accessor_type "mcp_server", product = its tool's id,
                can_send_out = the server's own egress (NULL on rows from before 0004)
  reach         access edge server -> folder asset; evidence_kind = how, can_write = write,
                can_send_out = the server's egress; resolved_at NULL = currently observed
  finding       finding on a file asset; the file's parent_asset_id is the deepest reached
                folder above it; details hold line + fingerprint (the fingerprint is never read)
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
- Paths are the display paths stored at upload; with hashed paths (display_path NULL) the
  asset's external key stands in and folder containment falls back to parent_asset_id.
- Severity "critical" (not produced by devices today) is reported as "high"; suppressed
  findings are never listed.

Every function takes a session whose tenant context is already set (RLS) and also filters by
organization id explicitly. Each request runs a fixed handful of queries, whatever the size.
"""

import ntpath
import posixpath
import uuid
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import Integer, and_, func, select
from sqlalchemy.orm import Session, aliased

from app.devices.models import Device
from app.devices.upload_models import DeviceUploadBatch
from app.exposure.models import AccessEdge, Accessor, Asset, Finding
from app.exposure.schemas import (
    DeviceExposure,
    DeviceExposureRow,
    DeviceInfo,
    ExposureSummary,
    FindingOut,
    ReachableBy,
    ReachOut,
    ServerOut,
    SeverityCounts,
    ToolOut,
)

SOURCE_KIND = "device"
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
STATUS_FILTER = {"open": ("open",), "resolved": ("resolved",), "all": ("open", "resolved")}


def _severity(raw: str) -> str:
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


def _shown(display_path: str | None, external_key: str) -> str:
    return display_path if display_path is not None else external_key


def _counts(by_sev: dict[str, int]) -> SeverityCounts:
    return SeverityCounts(**{k: by_sev.get(k, 0) for k in SEVERITY_RANK})


# ---------------------------------------------------------------- shared pieces


def _upload_times(db: Session, org_id: uuid.UUID, device_ids: list[uuid.UUID] | None):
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


def list_device_exposure(db: Session, org_id: uuid.UUID) -> list[DeviceExposureRow]:
    devices = db.execute(select(Device).where(Device.organization_id == org_id)).scalars().all()
    if not devices:
        return []
    uploads = _upload_times(db, org_id, None)

    tools: dict[uuid.UUID, int] = defaultdict(int)
    for source_id, last_seen_at in db.execute(
        select(Accessor.source_id, Accessor.last_seen_at).where(
            Accessor.organization_id == org_id,
            Accessor.source_kind == SOURCE_KIND,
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
                AccessEdge.resolved_at.is_(None),
            )
            .group_by(Asset.source_id)
        ).all()
    )

    by_sev: dict[uuid.UUID, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for source_id, severity, n in db.execute(
        select(Asset.source_id, Finding.severity, func.count())
        .join(Asset, Asset.id == Finding.asset_id)
        .where(
            Finding.organization_id == org_id,
            Finding.status == "open",
            Asset.source_kind == SOURCE_KIND,
        )
        .group_by(Asset.source_id, Finding.severity)
    ).all():
        by_sev[source_id][_severity(severity)] += n

    out = [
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
        )
        for d in devices
    ]
    out.sort(key=lambda r: (-r.by_severity.high, r.name, str(r.device_id)))
    return out


# ---------------------------------------------------------------- one device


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


def device_exposure(
    db: Session, org_id: uuid.UUID, device_id: uuid.UUID, status: str
) -> DeviceExposure | None:
    device = db.execute(
        select(Device).where(Device.id == device_id, Device.organization_id == org_id)
    ).scalar_one_or_none()
    if device is None:
        return None
    last_upload, cutoff = _upload_times(db, org_id, [device.id]).get(device.id, (None, None))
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
        ).where(*scope, Accessor.source_id == device.id)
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
        .where(*scope, Accessor.source_id == device.id, AccessEdge.resolved_at.is_(None))
    ).all()
    edges = [
        _Edge(acc, folder_id, _shown(path, key), write, bool(egress), how)
        for acc, write, egress, how, folder_id, path, key in edge_rows
    ]

    # 3. Findings (open ones always, for the counts) on this device's files.
    parent = aliased(Asset)
    wanted = set(STATUS_FILTER[status]) | {"open"}
    finding_rows = db.execute(
        select(
            Finding.id,
            Finding.rule_id,
            Finding.severity,
            Finding.status,
            Finding.first_seen_at,
            Finding.last_seen_at,
            Finding.details["line"].astext.cast(Integer),
            Finding.details["ai_note"].astext,
            Asset.display_path,
            Asset.external_key,
            parent.id,
            parent.display_path,
            parent.external_key,
        )
        .join(Asset, Asset.id == Finding.asset_id)
        .outerjoin(
            parent,
            and_(parent.id == Asset.parent_asset_id, parent.organization_id == org_id),
        )
        .where(
            Finding.organization_id == org_id,
            Finding.status.in_(sorted(wanted)),
            Asset.source_kind == SOURCE_KIND,
            Asset.source_id == device.id,
        )
    ).all()

    ai_checks = db.execute(
        select(DeviceUploadBatch.counts["ai_checks"].astext)
        .where(
            DeviceUploadBatch.organization_id == org_id, DeviceUploadBatch.device_id == device.id
        )
        .order_by(DeviceUploadBatch.received_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    out = _assemble(device, last_upload, cutoff, accessors, edges, finding_rows, status)
    out.ai_checks = ai_checks
    return out


def _server_egress(s: _Server) -> bool:
    """The server's own flag; older rows without one fall back to their edges."""
    if s.can_send_out is not None:
        return s.can_send_out
    return any(e.egress for e in s.edges)


def _assemble(
    device: Device,
    last_upload: datetime | None,
    cutoff: datetime | None,
    accessors: Any,
    edges: list[_Edge],
    finding_rows: Any,
    status: str,
) -> DeviceExposure:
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

    # Folder lookup for containment: by path and by asset id.
    folder_by_path = {e.folder_path: e.folder_id for s in listed for e in s.edges}
    edges_by_folder: dict[uuid.UUID, list[tuple[_Server, _Edge]]] = defaultdict(list)
    for s in listed:
        for e in s.edges:
            edges_by_folder[e.folder_id].append((s, e))

    def folders_over(path: str, parent_id: uuid.UUID | None) -> set[uuid.UUID]:
        found = {folder_by_path[p] for p in _ancestors(path) if p in folder_by_path}
        if parent_id is not None and parent_id in edges_by_folder:
            found.add(parent_id)
        return found

    tool_out: dict[str, bool] = defaultdict(bool)
    for s in listed:
        tool_out[s.tool_id] |= _server_egress(s)

    open_per_folder: dict[uuid.UUID, int] = defaultdict(int)
    by_sev: dict[str, int] = defaultdict(int)
    shown = set(STATUS_FILTER[status])
    findings: list[FindingOut] = []
    for (
        fid,
        rule_id,
        severity,
        fstatus,
        first_seen,
        last_seen,
        line,
        ai_note,
        fpath,
        fkey,
        parent_id,
        ppath,
        pkey,
    ) in finding_rows:
        path = _shown(fpath, fkey)
        over = folders_over(fpath or "", parent_id)
        sev = _severity(severity)
        if fstatus == "open":
            by_sev[sev] += 1
            for folder_id in over:
                open_per_folder[folder_id] += 1
        if fstatus not in shown:
            continue
        reach: dict[tuple[str, str], list[bool]] = {}
        for folder_id in over:
            for s, e in edges_by_folder[folder_id]:
                flags = reach.setdefault((s.tool_id, s.name), [False, False])
                flags[0] |= e.write
                flags[1] |= e.egress
        findings.append(
            FindingOut(
                id=fid,
                rule_id=rule_id,
                severity=sev,
                path=path,
                line=line,
                folder_path=None if parent_id is None else _shown(ppath, pkey),
                status=fstatus,
                ai_note=ai_note if ai_note in ("likely-example", "ai-label") else None,
                first_seen_at=first_seen,
                last_seen_at=last_seen,
                reachable_by=[
                    ReachableBy(
                        tool_id=t, server=n, write=w, egress=g, tool_egress=g or tool_out[t]
                    )
                    for (t, n), (w, g) in sorted(reach.items())
                ],
            )
        )
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.path, f.line or 0, str(f.id)))

    tools = []
    for tool_id, name in tool_names.items():
        tool_servers = [s for s in listed if s.tool_id == tool_id]
        tools.append(
            ToolOut(
                tool_id=tool_id,
                name=name,
                egress=tool_out[tool_id],
                servers=[
                    ServerOut(
                        name=s.name,
                        egress=_server_egress(s),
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
            folders=len(edges_by_folder),
            open_findings=sum(by_sev.values()),
            by_severity=_counts(by_sev),
        ),
        tools=tools,
        findings=findings,
    )
