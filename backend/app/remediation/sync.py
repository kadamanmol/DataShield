"""After a scan: move remediations with what the scan did to their findings.

Called at the end of every ingest, in the ingest's transaction (the caller commits):
  - device findings upload (app.devices.findings_service.ingest, after the AI rules),
  - MCP events upload (app.devices.mcp_events_service.ingest, after AI-005 / AI-006),
  - cloud ingest (app.cloud.ingest.ingest, v1 and v2).

  finding resolved, remediation in_progress or fixed_pending_verify -> verified (verified_at)
  finding open again, remediation verified                          -> open (verified_at cleared)

An open remediation stays open when its finding resolves (nobody said they fixed it), and a
dismissed one is untouched (its finding is suppressed, which no scan changes). Each move adds
a timeline event with no actor (a scan) and an audit entry. The scope limits the sweep to the
findings the ingest could have changed (one device, or one cloud account).
"""

import uuid
from dataclasses import dataclass

from sqlalchemy import ColumnElement, and_, func, or_, select, update
from sqlalchemy.orm import Session

from app.audit import service as audit
from app.exposure.models import Accessor, Asset, Finding
from app.remediation.models import Remediation, RemediationEvent
from app.remediation.states import VERIFY_FROM


@dataclass
class SyncCounts:
    verified: int = 0
    reopened: int = 0


def device_scope(organization_id: uuid.UUID, device_id: uuid.UUID) -> ColumnElement[bool]:
    """The findings of one device: on its assets, or (MCP risks) on its accessors."""
    assets = select(Asset.id).where(
        Asset.organization_id == organization_id,
        Asset.source_kind == "device",
        Asset.source_id == device_id,
    )
    accessors = select(Accessor.id).where(
        Accessor.organization_id == organization_id,
        Accessor.source_kind == "device",
        Accessor.source_id == device_id,
    )
    return or_(Finding.asset_id.in_(assets), Finding.accessor_id.in_(accessors))


def _move(
    db: Session,
    organization_id: uuid.UUID,
    scope: ColumnElement[bool],
    *,
    from_states: tuple[str, ...],
    finding_status: str,
    to_state: str,
    kind: str,
) -> int:
    rows = db.execute(
        select(Remediation.id, Remediation.state, Remediation.finding_id)
        .join(
            Finding,
            and_(
                Finding.id == Remediation.finding_id,
                Finding.organization_id == Remediation.organization_id,
            ),
        )
        .where(
            Remediation.organization_id == organization_id,
            Remediation.state.in_(from_states),
            Finding.status == finding_status,
            scope,
        )
        .order_by(Remediation.id)
        .with_for_update(of=Remediation)
    ).all()
    if not rows:
        return 0
    db.execute(
        update(Remediation)
        .where(
            Remediation.organization_id == organization_id,
            Remediation.id.in_([r.id for r in rows]),
        )
        .values(
            state=to_state,
            verified_at=func.now() if to_state == "verified" else None,
            updated_at=func.now(),
        )
        .execution_options(synchronize_session=False)
    )
    db.add_all(
        RemediationEvent(
            organization_id=organization_id,
            remediation_id=r.id,
            actor_user_id=None,
            occurred_at=func.clock_timestamp(),
            kind=kind,
            from_state=r.state,
            to_state=to_state,
        )
        for r in rows
    )
    for r in rows:
        audit.record(
            db,
            organization_id=organization_id,
            actor_user_id=None,
            action=f"remediation.{kind}",
            target_type="remediation",
            target_id=str(r.id),
            details={"finding_id": str(r.finding_id), "from": r.state, "to": to_state},
        )
    return len(rows)


def after_scan(db: Session, organization_id: uuid.UUID, scope: ColumnElement[bool]) -> SyncCounts:
    """Verify and reopen remediations within scope. Does NOT commit."""
    scope = and_(Finding.organization_id == organization_id, scope)
    verified = _move(
        db,
        organization_id,
        scope,
        from_states=VERIFY_FROM,
        finding_status="resolved",
        to_state="verified",
        kind="verified",
    )
    reopened = _move(
        db,
        organization_id,
        scope,
        from_states=("verified",),
        finding_status="open",
        to_state="open",
        kind="reopened",
    )
    return SyncCounts(verified=verified, reopened=reopened)


def after_device_scan(db: Session, organization_id: uuid.UUID, device_id: uuid.UUID) -> SyncCounts:
    return after_scan(db, organization_id, device_scope(organization_id, device_id))
