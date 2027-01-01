"""Map one device findings upload onto the shared exposure model, in one transaction.

  tool                 -> accessor (accessor_type "ai_tool")
  tool's MCP server    -> accessor (accessor_type "mcp_server")
  reached folder       -> asset (asset_type "folder")
  server reaches folder-> access edge (server accessor -> folder asset)
  finding's file       -> asset (asset_type "file"), parent = deepest reached folder above it
  finding              -> finding row (fingerprint and line in details, never a secret value)
  then                 -> risk findings (AI-*) from app.rules.ai_device on the stored model,
                          and the MCP proxy risks (AI-005 / AI-006) from app.rules.ai_mcp_engine
  server's "wrapped"   -> accessors.attributes.wrapped, when the agent reports it
  last                 -> remediations of the device's findings verified / reopened
                          (app.remediation.sync)

Every row is upserted on the unique keys of migration 0002, so a rescan moves last_seen_at
instead of adding rows. Keys are built by the server from the device id that the credential
proved, so one device can never write over another device's rows.
"""

import hashlib
import ntpath
import posixpath
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import case, false, func, literal_column, select, true, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.database.session import set_org_context
from app.devices.findings_schemas import FindingsUpload, UploadCounts
from app.devices.models import Device
from app.devices.upload_models import DeviceUploadBatch
from app.exposure.models import AccessEdge, Accessor, Asset, Finding
from app.remediation import sync as remediation_sync
from app.rules import ai_device, ai_mcp_engine
from app.rules.catalog import RISK_PREFIX

SOURCE_KIND = "device"
EDGE_CONFIDENCE = "observed"  # read straight from the tool's own config file
CHUNK = 1000  # rows per INSERT, well under PostgreSQL's 65535 bind parameters


@dataclass
class IngestResult:
    status: str  # "accepted" | "duplicate"
    counts: UploadCounts
    risks: ai_device.RiskCounts | None = None  # set when accepted (the rules ran)


# ---------------------------------------------------------------- keys and paths


def normalize_path(path: str) -> str:
    if path.startswith("/"):
        cleaned = posixpath.normpath(path)
        return "/" + cleaned.lstrip("/")  # normpath keeps a leading "//"
    return ntpath.normpath(path)


def _parent_dir(path: str) -> str:
    return posixpath.dirname(path) if path.startswith("/") else ntpath.dirname(path)


def asset_key(device_id: uuid.UUID, path: str) -> str:
    """Stable asset identity: SHA-256 of device id + normalised path (hash-ready from day one;
    the real path lives in display_path for individual installs)."""
    return hashlib.sha256(f"device:{device_id}\x00{path}".encode()).hexdigest()


def tool_key(device_id: uuid.UUID, tool_id: str) -> str:
    return f"device:{device_id}:{tool_id}"


def server_key(device_id: uuid.UUID, tool_id: str, server_name: str) -> str:
    return f"device:{device_id}:{tool_id}/mcp/{server_name}"


def finding_key(device_id: uuid.UUID, path: str, rule_id: str, fingerprint: str) -> str:
    raw = f"device:{device_id}\x00{path}\x00{rule_id}\x00{fingerprint}"
    return hashlib.sha256(raw.encode()).hexdigest()


def _chunks(rows: Sequence[dict[str, Any]]) -> Iterable[Sequence[dict[str, Any]]]:
    for i in range(0, len(rows), CHUNK):
        yield rows[i : i + CHUNK]


# ---------------------------------------------------------------- upserts


def _upsert_accessors(db: Session, rows: list[dict[str, Any]]) -> dict[str, uuid.UUID]:
    ids: dict[str, uuid.UUID] = {}
    for chunk in _chunks(rows):
        stmt = insert(Accessor).values(list(chunk))
        stmt = stmt.on_conflict_do_update(
            constraint="uq_accessors_org_external_key",
            set_={
                "name": stmt.excluded.name,
                "product": stmt.excluded.product,
                "can_send_out": stmt.excluded.can_send_out,
                "last_seen_at": func.now(),
            },
        ).returning(Accessor.external_key, Accessor.id)
        ids.update({k: i for k, i in db.execute(stmt).all()})
    return ids


def _upsert_assets(db: Session, rows: list[dict[str, Any]]) -> dict[str, uuid.UUID]:
    ids: dict[str, uuid.UUID] = {}
    for chunk in _chunks(rows):
        stmt = insert(Asset).values(list(chunk))
        stmt = stmt.on_conflict_do_update(
            constraint="uq_assets_org_external_key",
            set_={
                "asset_type": stmt.excluded.asset_type,
                "display_path": stmt.excluded.display_path,
                "parent_asset_id": stmt.excluded.parent_asset_id,
                "state": "active",
                "last_seen_at": func.now(),
            },
        ).returning(Asset.external_key, Asset.id)
        ids.update({k: i for k, i in db.execute(stmt).all()})
    return ids


def _upsert_edges(db: Session, rows: list[dict[str, Any]]) -> list[uuid.UUID]:
    ids: list[uuid.UUID] = []
    for chunk in _chunks(rows):
        stmt = insert(AccessEdge).values(list(chunk))
        stmt = stmt.on_conflict_do_update(
            constraint="uq_access_edges_org_accessor_asset_kind",
            set_={
                "can_read": stmt.excluded.can_read,
                "can_write": stmt.excluded.can_write,
                "can_send_out": stmt.excluded.can_send_out,
                "evidence": stmt.excluded.evidence,
                "confidence": stmt.excluded.confidence,
                "last_seen_at": func.now(),
                "resolved_at": None,
            },
        ).returning(AccessEdge.id)
        ids += list(db.execute(stmt).scalars())
    return ids


def _upsert_findings(db: Session, rows: list[dict[str, Any]]) -> list[uuid.UUID]:
    ids: list[uuid.UUID] = []
    reopen = Finding.status == "resolved"  # seen again; a suppressed finding stays suppressed
    for chunk in _chunks(rows):
        stmt = insert(Finding).values(list(chunk))
        stmt = stmt.on_conflict_do_update(
            constraint="uq_findings_org_dedup_key",
            set_={
                "severity": stmt.excluded.severity,
                "rule_version": stmt.excluded.rule_version,
                "details": stmt.excluded.details,
                "asset_id": stmt.excluded.asset_id,
                "last_seen_at": func.now(),
                "status": case((reopen, "open"), else_=Finding.status),
                "resolved_at": case((reopen, None), else_=Finding.resolved_at),
            },
        ).returning(Finding.id)
        ids += list(db.execute(stmt).scalars())
    return ids


def _set_wrapped(db: Session, accessor_ids: dict[str, uuid.UUID], wrapped: dict[str, bool]) -> None:
    """attributes.wrapped for the servers whose wrapping the agent reported (other keys kept)."""
    for flag in (True, False):
        ids = sorted(accessor_ids[k] for k, v in wrapped.items() if v is flag and k in accessor_ids)
        if not ids:
            continue
        db.execute(
            update(Accessor)
            .where(Accessor.id.in_(ids))
            .values(
                attributes=func.coalesce(Accessor.attributes, func.jsonb_build_object()).op("||")(
                    func.jsonb_build_object(
                        literal_column("'wrapped'"), true() if flag else false()
                    )
                )
            )
            .execution_options(synchronize_session=False)
        )


# ---------------------------------------------------------------- ingest


def find_batch(db: Session, device_id: uuid.UUID, batch_id: uuid.UUID) -> DeviceUploadBatch | None:
    return db.execute(
        select(DeviceUploadBatch).where(
            DeviceUploadBatch.device_id == device_id, DeviceUploadBatch.batch_id == batch_id
        )
    ).scalar_one_or_none()


def ingest(
    db: Session, device: Device, organization_id: uuid.UUID, body: FindingsUpload
) -> IngestResult:
    """Apply the upload. Does NOT commit; the caller commits (or rolls back) once."""
    existing = find_batch(db, device.id, body.batch_id)
    if existing is not None:
        return IngestResult("duplicate", UploadCounts.model_validate(existing.counts))

    dev = device.id
    base = {"organization_id": organization_id, "source_kind": SOURCE_KIND, "source_id": dev}
    counts = UploadCounts()

    # 1. Accessors: tools and their MCP servers (repeats in one batch are merged).
    accessor_rows: dict[str, dict[str, Any]] = {}
    # (server key, folder path, how) -> edge facts
    reach_facts: dict[tuple[str, str, str], dict[str, Any]] = {}
    folders: set[str] = set()
    wrapped: dict[str, bool] = {}  # server key -> runs through the MCP proxy (when reported)
    for tool in body.tools:
        tool_out = accessor_rows.get(tool_key(dev, tool.id), {}).get("can_send_out", False)
        accessor_rows[tool_key(dev, tool.id)] = {
            **base,
            "accessor_type": "ai_tool",
            "name": tool.name,
            "product": tool.id,
            "external_key": tool_key(dev, tool.id),
            "can_send_out": bool(tool_out or any(s.egress for s in tool.servers)),
        }
        for server in tool.servers:
            skey = server_key(dev, tool.id, server.name)
            earlier = accessor_rows.get(skey, {}).get("can_send_out", False)
            accessor_rows[skey] = {
                **base,
                "accessor_type": "mcp_server",
                "name": server.name,
                "product": tool.id,
                "external_key": skey,
                "can_send_out": bool(earlier or server.egress),
            }
            if server.wrapped is not None:
                wrapped[skey] = wrapped.get(skey, False) or server.wrapped
            for reach in server.reaches:
                path = normalize_path(reach.path)
                folders.add(path)
                fact = reach_facts.setdefault(
                    (skey, path, reach.how),
                    {
                        "write": False,
                        "egress": False,
                        "evidence": {
                            "how": reach.how,
                            "config_path": tool.config_path,
                            "tool_id": tool.id,
                            "server": server.name,
                            "command": server.command,
                        },
                    },
                )
                fact["write"] = fact["write"] or reach.write
                fact["egress"] = fact["egress"] or server.egress

    accessor_ids = _upsert_accessors(db, [accessor_rows[k] for k in sorted(accessor_rows)])
    _set_wrapped(db, accessor_ids, wrapped)
    counts.tools = len({t.id for t in body.tools})
    counts.mcp_servers = len(accessor_rows) - counts.tools

    # 2. Reached folders.
    folder_rows = {
        asset_key(dev, p): {
            **base,
            "asset_type": "folder",
            "external_key": asset_key(dev, p),
            "display_path": p,
            "parent_asset_id": None,
        }
        for p in folders
    }
    folder_ids = _upsert_assets(db, [folder_rows[k] for k in sorted(folder_rows)])
    counts.folders = len(folder_rows)

    # 3. Access edges: MCP server -> folder.
    edge_rows = [
        {
            "organization_id": organization_id,
            "accessor_id": accessor_ids[skey],
            "asset_id": folder_ids[asset_key(dev, path)],
            "can_read": True,
            "can_write": fact["write"],
            "can_send_out": fact["egress"],
            "evidence_kind": how,
            "evidence": fact["evidence"],
            "confidence": EDGE_CONFIDENCE,
        }
        for (skey, path, how), fact in sorted(reach_facts.items())
    ]
    edge_ids = _upsert_edges(db, edge_rows)
    counts.access_edges = len(edge_rows)

    # 4. Files with findings, each under the deepest reached folder that contains it.
    def parent_folder_id(path: str) -> uuid.UUID | None:
        current = path
        while True:
            parent = _parent_dir(current)
            if parent == current or not parent:
                return None
            if parent in folders:
                return folder_ids[asset_key(dev, parent)]
            current = parent

    file_rows: dict[str, dict[str, Any]] = {}
    finding_rows: dict[str, dict[str, Any]] = {}
    for f in body.findings:
        path = normalize_path(f.path)
        fkey = asset_key(dev, path)
        file_rows.setdefault(
            fkey,
            {
                **base,
                "asset_type": "file",
                "external_key": fkey,
                "display_path": path,
                "parent_asset_id": parent_folder_id(path),
            },
        )
        dkey = finding_key(dev, path, f.rule_id, f.fingerprint)
        finding_rows.setdefault(
            dkey,
            {
                "organization_id": organization_id,
                "rule_id": f.rule_id,
                # The agent does not report rule versions yet; the contract version stands in.
                "rule_version": str(body.schema_version),
                "severity": f.severity,
                "status": "open",
                "asset_key": fkey,
                "details": {
                    "fingerprint": f.fingerprint,
                    "line": f.line,
                    **({"ai_note": f.ai_note} if f.ai_note else {}),
                },
                "dedup_key": dkey,
            },
        )
    file_ids = _upsert_assets(db, [file_rows[k] for k in sorted(file_rows)])
    counts.files = len(file_rows)

    for row in finding_rows.values():
        row["asset_id"] = file_ids[row.pop("asset_key")]
    finding_ids = _upsert_findings(db, [finding_rows[k] for k in sorted(finding_rows)])
    counts.findings = len(finding_rows)

    # 5. complete=true: this batch is the whole picture; whatever is missing is resolved.
    if body.complete:
        device_assets = select(Asset.id).where(
            Asset.source_kind == SOURCE_KIND, Asset.source_id == dev
        )
        device_accessors = select(Accessor.id).where(
            Accessor.source_kind == SOURCE_KIND, Accessor.source_id == dev
        )
        counts.resolved_findings = len(
            db.execute(
                update(Finding)
                .where(
                    Finding.status == "open",
                    Finding.asset_id.in_(device_assets),
                    Finding.id.not_in(finding_ids),
                    # Risk findings (AI-*) are the rules engine's to resolve, below.
                    ~Finding.rule_id.startswith(RISK_PREFIX, autoescape=True),
                )
                .values(status="resolved", resolved_at=func.now())
                .returning(Finding.id)
            ).all()
        )
        counts.resolved_access_edges = len(
            db.execute(
                update(AccessEdge)
                .where(
                    AccessEdge.resolved_at.is_(None),
                    AccessEdge.accessor_id.in_(device_accessors),
                    AccessEdge.id.not_in(edge_ids),
                )
                .values(resolved_at=func.now())
                .returning(AccessEdge.id)
            ).all()
        )
        seen_assets = list(folder_ids.values()) + list(file_ids.values())
        counts.not_observed_assets = len(
            db.execute(
                update(Asset)
                .where(
                    Asset.state == "active",
                    Asset.source_kind == SOURCE_KIND,
                    Asset.source_id == dev,
                    Asset.id.not_in(seen_assets),
                )
                .values(state="not_observed")
                .returning(Asset.id)
            ).all()
        )

    # 6. The receipt. A concurrent upload of the same batch wins the race: report duplicate.
    receipt = db.execute(
        insert(DeviceUploadBatch)
        .values(
            organization_id=organization_id,
            device_id=dev,
            batch_id=body.batch_id,
            scan_started_at=body.scan_started_at,
            scan_finished_at=body.scan_finished_at,
            complete=body.complete,
            # ai_checks rides along with the counts; the response model ignores it.
            counts={
                **counts.model_dump(),
                **({"ai_checks": body.ai_checks} if body.ai_checks else {}),
            },
        )
        .on_conflict_do_nothing(constraint="uq_device_upload_batches_device_batch")
        .returning(DeviceUploadBatch.id)
    ).first()
    if receipt is None:
        db.rollback()  # drop this request's writes; the winner already applied the same batch
        set_org_context(db, organization_id)  # the rollback ended the transaction-local context
        stored = find_batch(db, dev, body.batch_id)
        return IngestResult(
            "duplicate", UploadCounts.model_validate(stored.counts) if stored else counts
        )

    # 7. Risk rules on the stored model, in the same transaction (after the receipt, so a
    # complete upload already counts as the latest one when deciding which tools are current).
    risks = ai_device.evaluate(db, organization_id, dev, complete=body.complete)
    # MCP proxy risks (AI-005 / AI-006) depend on whether a server can send data out, which a
    # scan may change, and a risk with no event for 30 days resolves here when the proxy is quiet.
    # Its counts stay out of this upload's receipt and audit, which describe the scan's rules.
    ai_mcp_engine.evaluate(db, organization_id, dev)
    # 8. Fixes: a finding this scan resolved verifies its remediation; one that came back
    # reopens a verified one (app.remediation.sync).
    remediation_sync.after_device_scan(db, organization_id, dev)
    return IngestResult("accepted", counts, risks)
