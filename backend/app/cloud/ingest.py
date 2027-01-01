"""Store one AWS inventory in the shared exposure model and run the AWS rules on it, in the
caller's transaction (the worker commits once, together with the job's result).

Row shapes come from app.cloud.mapping (pure). Every row is upserted on the unique keys of
migration 0002, so a repeated scan keeps the same ids and moves last_seen_at:

  buckets     -> assets (state back to 'active' when seen again)
  identities  -> accessors
  reach       -> access edges (resolved_at cleared when seen again)
  findings    -> findings; a resolved finding that comes back reopens, a suppressed one stays

Then reconciliation:
  - findings of the account no longer produced are resolved (on a partial scan only those
    whose subject was read and whose checks were not left unknown: app.cloud.mapping);
  - after a complete (non-partial) scan only: buckets not seen become 'missing' and edges not
    seen are resolved. A partial scan never marks anything missing.

The caller must have set the organization's RLS context (set_org_context).
"""

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import case, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.cloud import mapping
from app.exposure.models import AccessEdge, Accessor, Asset, Finding
from app.rules.cloud_aws import evaluate_all

CHUNK = 1000  # rows per INSERT, well under PostgreSQL's 65535 bind parameters


@dataclass
class IngestResult:
    summary: dict[str, Any]
    partial: bool
    findings: int = 0
    resolved_findings: int = 0
    missing_assets: int = 0
    resolved_edges: int = 0
    unknowns: int = 0
    finding_ids: list[uuid.UUID] = field(default_factory=list)


def _chunks(rows: Sequence[dict[str, Any]]) -> Iterable[Sequence[dict[str, Any]]]:
    for i in range(0, len(rows), CHUNK):
        yield rows[i : i + CHUNK]


def _upsert_assets(db: Session, rows: list[dict[str, Any]]) -> dict[str, uuid.UUID]:
    ids: dict[str, uuid.UUID] = {}
    for chunk in _chunks(rows):
        stmt = insert(Asset).values(list(chunk))
        stmt = stmt.on_conflict_do_update(
            constraint="uq_assets_org_external_key",
            set_={
                "display_path": stmt.excluded.display_path,
                "attributes": stmt.excluded["attributes"],
                "state": "active",
                "last_seen_at": func.now(),
            },
        ).returning(Asset.external_key, Asset.id)
        ids.update({k: i for k, i in db.execute(stmt).all()})
    return ids


def _upsert_accessors(db: Session, rows: list[dict[str, Any]]) -> dict[str, uuid.UUID]:
    ids: dict[str, uuid.UUID] = {}
    for chunk in _chunks(rows):
        stmt = insert(Accessor).values(list(chunk))
        stmt = stmt.on_conflict_do_update(
            constraint="uq_accessors_org_external_key",
            set_={
                "accessor_type": stmt.excluded.accessor_type,
                "name": stmt.excluded.name,
                "attributes": stmt.excluded["attributes"],
                "last_seen_at": func.now(),
            },
        ).returning(Accessor.external_key, Accessor.id)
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
                "accessor_id": stmt.excluded.accessor_id,
                "last_seen_at": func.now(),
                "status": case((reopen, "open"), else_=Finding.status),
                "resolved_at": case((reopen, None), else_=Finding.resolved_at),
            },
        ).returning(Finding.id)
        ids += list(db.execute(stmt).scalars())
    return ids


def account_findings_filter(organization_id: uuid.UUID, cloud_account_id: uuid.UUID) -> list:
    """WHERE clauses selecting the AWS rule findings of one connected account."""
    return [
        Finding.organization_id == organization_id,
        Finding.rule_id.startswith(mapping.RULE_PREFIX, autoescape=True),
        Finding.details["cloud_account_id"].astext == str(cloud_account_id),
    ]


def ingest(
    db: Session,
    organization_id: uuid.UUID,
    cloud_account_id: uuid.UUID,
    inventory: dict[str, Any],
) -> IngestResult:
    """Apply one inventory for one cloud account. Does NOT commit."""
    inventory = mapping.sanitized_inventory(inventory)
    base = {
        "organization_id": organization_id,
        "source_kind": mapping.SOURCE_KIND,
        "source_id": cloud_account_id,
    }
    partial = bool(inventory.get("partial"))

    # 1. Buckets and identities.
    asset_ids = _upsert_assets(db, mapping.bucket_rows(inventory, base))
    accessor_ids = _upsert_accessors(db, mapping.identity_rows(inventory, base))

    # 2. Reach -> access edges.
    edge_rows = [
        {
            "organization_id": organization_id,
            "accessor_id": accessor_ids[e.accessor_key],
            "asset_id": asset_ids[e.asset_key],
            "can_read": e.can_read,
            "can_write": e.can_write,
            "can_send_out": None,
            "evidence_kind": mapping.EDGE_KIND,
            "evidence": e.evidence,
            "confidence": mapping.EDGE_CONFIDENCE,
        }
        for e in mapping.edge_facts(inventory)
    ]
    edge_ids = _upsert_edges(db, edge_rows)

    # 3. Rules -> findings, on the bucket asset or the identity accessor of their subject.
    evaluation = evaluate_all(inventory, now=mapping.scanned_at(inventory))
    facts = mapping.finding_facts(evaluation.findings, organization_id, cloud_account_id)
    finding_rows = [
        {
            "organization_id": organization_id,
            "rule_id": f.rule_id,
            "rule_version": f.rule_version,
            "severity": f.severity,
            "status": "open",
            "asset_id": asset_ids.get(f.subject_key) if f.subject_kind == "bucket" else None,
            "accessor_id": (
                accessor_ids.get(f.subject_key) if f.subject_kind in ("user", "role") else None
            ),
            "details": f.details,
            "dedup_key": f.dedup_key,
        }
        for f in facts
    ]
    finding_ids = _upsert_findings(db, finding_rows)

    # 4. Findings no longer produced.
    open_rows = db.execute(
        select(
            Finding.id,
            Finding.dedup_key,
            Finding.rule_id,
            Finding.details["subject_arn"].astext,
            Finding.details["key_last4"].astext,
        ).where(
            *account_findings_filter(organization_id, cloud_account_id),
            Finding.status == "open",
        )
    ).all()
    stale = mapping.findings_to_resolve(
        [mapping.OpenFinding(*row) for row in open_rows],
        {f.dedup_key for f in facts},
        partial=partial,
        seen=mapping.seen_subjects(inventory),
        unknowns=evaluation.unknowns,
    )
    if stale:
        db.execute(
            update(Finding)
            .where(Finding.id.in_(stale), Finding.status == "open")
            .values(status="resolved", resolved_at=func.now())
        )

    result = IngestResult(
        summary=mapping.summary(inventory, evaluation.findings),
        partial=partial,
        findings=len(finding_ids),
        resolved_findings=len(stale),
        unknowns=len(evaluation.unknowns),
        finding_ids=finding_ids,
    )

    # 5. Complete scan: what was not seen is gone.
    if not partial:
        account_accessors = select(Accessor.id).where(
            Accessor.organization_id == organization_id,
            Accessor.source_kind == mapping.SOURCE_KIND,
            Accessor.source_id == cloud_account_id,
        )
        result.resolved_edges = len(
            db.execute(
                update(AccessEdge)
                .where(
                    AccessEdge.organization_id == organization_id,
                    AccessEdge.resolved_at.is_(None),
                    AccessEdge.evidence_kind == mapping.EDGE_KIND,
                    AccessEdge.accessor_id.in_(account_accessors),
                    AccessEdge.id.not_in(edge_ids),
                )
                .values(resolved_at=func.now())
                .returning(AccessEdge.id)
            ).all()
        )
        result.missing_assets = len(
            db.execute(
                update(Asset)
                .where(
                    Asset.organization_id == organization_id,
                    Asset.source_kind == mapping.SOURCE_KIND,
                    Asset.source_id == cloud_account_id,
                    Asset.state != "missing",
                    Asset.id.not_in(list(asset_ids.values())),
                )
                .values(state="missing")
                .returning(Asset.id)
            ).all()
        )
    return result
