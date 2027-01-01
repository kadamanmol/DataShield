"""Fix-it reads and changes (wave 3, F1). Every function takes a session whose tenant context
is already set (RLS) and also filters by organization id explicitly.

  fix_for_finding     GET  /findings/{id}/fix
  update              PUT  /findings/{id}/remediation  (creates on the first call)
  list_remediations   GET  /remediations
  list_events         GET  /remediations/{id}/events
  states_for          remediation_state of exposure and inventory rows

State rules live in app.remediation.states; what a scan does in app.remediation.sync.
"""

import uuid
from collections.abc import Iterable
from typing import Any

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.audit import service as audit
from app.auth.models import User
from app.exposure.models import Accessor, Asset, Finding
from app.organizations.models import Membership
from app.remediation import states
from app.remediation.models import Remediation, RemediationEvent
from app.remediation.schemas import (
    FindingFix,
    RemediationEventOut,
    RemediationItem,
    RemediationList,
    RemediationOut,
    RemediationUpdate,
    StateCounts,
    UserRef,
)
from app.remediation.states import ChangeError
from app.remediation.subjects import CLOUD_PREFIX, FindingFacts, summarize

MAX_LIST = 500


class NotFound(LookupError):
    pass


# ---------------------------------------------------------------- reading findings


def _facts_columns() -> tuple[Any, ...]:
    return (
        Finding.id,
        Finding.rule_id,
        Finding.severity,
        Finding.status,
        Asset.display_path,
        Asset.external_key,
        Asset.source_kind.label("asset_source_kind"),
        Asset.source_id.label("asset_source_id"),
        Accessor.name.label("accessor_name"),
        Accessor.product.label("accessor_product"),
        Accessor.source_kind.label("accessor_source_kind"),
        Accessor.source_id.label("accessor_source_id"),
    )


def _risk_details() -> Any:
    """Details of risk (AI-*) and cloud (AWS-*) findings only: evidence and subject, with no
    fingerprint. A device secret finding's details (fingerprint, line) never leave the DB."""
    shown = or_(
        Finding.rule_id.startswith("AI-", autoescape=True),
        Finding.rule_id.startswith(CLOUD_PREFIX, autoescape=True),
    )
    return case((shown, Finding.details), else_=None).label("details")


def _with_subjects(stmt: Any, org_id: uuid.UUID) -> Any:
    return stmt.outerjoin(
        Asset, and_(Asset.id == Finding.asset_id, Asset.organization_id == org_id)
    ).outerjoin(
        Accessor, and_(Accessor.id == Finding.accessor_id, Accessor.organization_id == org_id)
    )


def _facts(row: Any) -> FindingFacts:
    return FindingFacts(
        id=row.id,
        rule_id=row.rule_id,
        severity=row.severity,
        status=row.status,
        details=row.details or {},
        asset_path=row.display_path if row.display_path is not None else row.external_key,
        asset_display_path=row.display_path,
        asset_source_kind=row.asset_source_kind,
        asset_source_id=row.asset_source_id,
        accessor_name=row.accessor_name,
        accessor_product=row.accessor_product,
        accessor_source_kind=row.accessor_source_kind,
        accessor_source_id=row.accessor_source_id,
    )


def _load_finding(db: Session, org_id: uuid.UUID, finding_id: uuid.UUID) -> FindingFacts:
    stmt = select(*_facts_columns(), _risk_details()).select_from(Finding)
    row = db.execute(
        _with_subjects(stmt, org_id).where(
            Finding.organization_id == org_id, Finding.id == finding_id
        )
    ).first()
    if row is None:
        raise NotFound("Finding not found")
    return _facts(row)


# ---------------------------------------------------------------- remediations out


def _users(db: Session, ids: Iterable[uuid.UUID | None]) -> dict[uuid.UUID, UserRef]:
    wanted = sorted({i for i in ids if i is not None})
    if not wanted:
        return {}
    rows = db.execute(select(User.id, User.email).where(User.id.in_(wanted))).all()
    return {i: UserRef(id=i, email=e) for i, e in rows}


def _out(rem: Any, users: dict[uuid.UUID, UserRef]) -> RemediationOut:
    return RemediationOut(
        id=rem.id,
        finding_id=rem.finding_id,
        state=rem.state,
        assignee=users.get(rem.assignee_user_id) if rem.assignee_user_id else None,
        note=rem.note,
        dismissed_reason=rem.dismissed_reason,
        created_at=rem.created_at,
        updated_at=rem.updated_at,
        verified_at=rem.verified_at,
    )


def _remediation(
    db: Session, org_id: uuid.UUID, finding_id: uuid.UUID, *, lock: bool = False
) -> Remediation | None:
    stmt = select(Remediation).where(
        Remediation.organization_id == org_id, Remediation.finding_id == finding_id
    )
    if lock:
        stmt = stmt.with_for_update()
    return db.execute(stmt).scalar_one_or_none()


def fix_for_finding(db: Session, org_id: uuid.UUID, finding_id: uuid.UUID) -> FindingFix:
    facts = _load_finding(db, org_id, finding_id)
    finding, fix = summarize(facts)
    rem = _remediation(db, org_id, finding_id)
    out = None
    if rem is not None:
        out = _out(rem, _users(db, [rem.assignee_user_id]))
    return FindingFix(finding=finding, fix=fix, remediation=out)


# ---------------------------------------------------------------- changing one


def _check_assignee(db: Session, org_id: uuid.UUID, user_id: uuid.UUID) -> None:
    member = db.execute(
        select(Membership.id).where(
            Membership.organization_id == org_id, Membership.user_id == user_id
        )
    ).first()
    if member is None:
        raise ChangeError(422, "The assignee must be a member of the organization")


def _set_finding_status(db: Session, org_id: uuid.UUID, finding_id: uuid.UUID, status: str):
    finding = db.execute(
        select(Finding)
        .where(Finding.organization_id == org_id, Finding.id == finding_id)
        .with_for_update()
    ).scalar_one()
    finding.status = status
    if status == "open":
        finding.resolved_at = None


def update(
    db: Session,
    org_id: uuid.UUID,
    finding_id: uuid.UUID,
    body: RemediationUpdate,
    *,
    user_id: uuid.UUID,
    role: str,
    request_id: str | None = None,
) -> RemediationOut:
    """Create or change the finding's remediation. Does NOT commit. Raises NotFound or
    ChangeError (with its HTTP status)."""
    _load_finding(db, org_id, finding_id)  # 404 before anything else
    given = body.model_fields_set
    rem = _remediation(db, org_id, finding_id, lock=True)
    created = False
    if rem is None:
        if not states.may_assign(role):
            raise ChangeError(403, "Only owners and admins can start a fix")
        # A concurrent first call may win the race: then this one changes what it made.
        new_id = db.execute(
            insert(Remediation)
            .values(organization_id=org_id, finding_id=finding_id, created_by=user_id)
            .on_conflict_do_nothing(constraint="uq_remediations_org_finding")
            .returning(Remediation.id)
        ).scalar_one_or_none()
        created = new_id is not None
        rem = _remediation(db, org_id, finding_id, lock=True)
        if rem is None:  # pragma: no cover - the row exists after the insert
            raise NotFound("Remediation not found")
    elif not states.may_change(role, user_id, rem.assignee_user_id):
        raise ChangeError(403, "Only owners, admins and the assignee can change this fix")

    old_state = rem.state
    outcome = states.transition(
        None if created else rem.state,
        body.state if "state" in given else None,
        body.dismissed_reason if "dismissed_reason" in given else None,
        rem.dismissed_reason,
    )

    assignee_changed = False
    if "assignee_user_id" in given and body.assignee_user_id != rem.assignee_user_id:
        if not states.may_assign(role):
            raise ChangeError(403, "Only owners and admins can assign a fix")
        if body.assignee_user_id is not None:
            _check_assignee(db, org_id, body.assignee_user_id)
        assignee_changed = True

    note_changed = False
    if "note" in given:
        note = states.clean_note(body.note)
        note_changed = note != rem.note
    state_changed = outcome.state != old_state
    reason_changed = outcome.dismissed_reason != rem.dismissed_reason

    if not (created or state_changed or reason_changed or assignee_changed or note_changed):
        db.flush()
        return _out(rem, _users(db, [rem.assignee_user_id]))

    rem.state = outcome.state
    rem.dismissed_reason = outcome.dismissed_reason
    if assignee_changed:
        rem.assignee_user_id = body.assignee_user_id
    if note_changed:
        rem.note = note
    if state_changed and outcome.state != "verified":
        rem.verified_at = None
    rem.updated_at = func.now()
    if outcome.finding_status is not None:
        _set_finding_status(db, org_id, finding_id, outcome.finding_status)

    db.add(
        RemediationEvent(
            organization_id=org_id,
            remediation_id=rem.id,
            actor_user_id=user_id,
            occurred_at=func.clock_timestamp(),
            kind="created" if created else "updated",
            from_state=None if created else old_state,
            to_state=outcome.state,
            note=rem.note if note_changed else None,
            assignee_changed=assignee_changed,
            assignee_user_id=rem.assignee_user_id if assignee_changed else None,
            dismissed_reason=outcome.dismissed_reason,
        )
    )
    audit.record(
        db,
        organization_id=org_id,
        actor_user_id=user_id,
        action="remediation.created" if created else "remediation.updated",
        target_type="remediation",
        target_id=str(rem.id),
        # The note's text stays out of the audit trail: only whether it changed.
        details={
            "finding_id": str(finding_id),
            "from": None if created else old_state,
            "to": outcome.state,
            "dismissed_reason": outcome.dismissed_reason,
            "assignee_changed": assignee_changed,
            "assignee_user_id": str(rem.assignee_user_id) if rem.assignee_user_id else None,
            "note_changed": note_changed,
            "finding_status": outcome.finding_status,
        },
        request_id=request_id,
    )
    db.flush()
    db.refresh(rem)
    return _out(rem, _users(db, [rem.assignee_user_id]))


# ---------------------------------------------------------------- the queue


def _list_filters(org_id: uuid.UUID, assignee: uuid.UUID | None, source: str | None) -> list[Any]:
    where: list[Any] = [Remediation.organization_id == org_id]
    if assignee is not None:
        where.append(Remediation.assignee_user_id == assignee)
    cloud = Finding.rule_id.startswith(CLOUD_PREFIX, autoescape=True)
    if source == "cloud":
        where.append(cloud)
    elif source == "device":
        where.append(~cloud)
    return where


def _joined(stmt: Any, org_id: uuid.UUID) -> Any:
    return stmt.join(
        Finding,
        and_(Finding.id == Remediation.finding_id, Finding.organization_id == org_id),
    )


def list_remediations(
    db: Session,
    org_id: uuid.UUID,
    *,
    state: str | None = None,
    assignee: uuid.UUID | None = None,
    source: str | None = None,
    limit: int = 200,
) -> RemediationList:
    where = _list_filters(org_id, assignee, source)
    counts = StateCounts()
    for st, n in db.execute(
        _joined(select(Remediation.state, func.count()).select_from(Remediation), org_id)
        .where(*where)
        .group_by(Remediation.state)
    ).all():
        if st in states.STATES:
            setattr(counts, st, n)

    stmt = select(Remediation, *_facts_columns(), _risk_details()).select_from(Remediation)
    stmt = _with_subjects(_joined(stmt, org_id), org_id).where(*where)
    if state is not None:
        stmt = stmt.where(Remediation.state == state)
    rows = db.execute(
        stmt.order_by(Remediation.updated_at.desc(), Remediation.id).limit(
            max(1, min(limit, MAX_LIST))
        )
    ).all()
    users = _users(db, [r.Remediation.assignee_user_id for r in rows])
    items = []
    for row in rows:
        finding, _ = summarize(_facts(row))
        base = _out(row.Remediation, users)
        items.append(RemediationItem(**base.model_dump(), finding=finding))
    return RemediationList(items=items, counts=counts)


def list_events(
    db: Session, org_id: uuid.UUID, remediation_id: uuid.UUID
) -> list[RemediationEventOut]:
    exists = db.execute(
        select(Remediation.id).where(
            Remediation.organization_id == org_id, Remediation.id == remediation_id
        )
    ).first()
    if exists is None:
        raise NotFound("Remediation not found")
    rows = (
        db.execute(
            select(RemediationEvent)
            .where(
                RemediationEvent.organization_id == org_id,
                RemediationEvent.remediation_id == remediation_id,
            )
            .order_by(RemediationEvent.occurred_at, RemediationEvent.id)
        )
        .scalars()
        .all()
    )
    users = _users(db, [u for e in rows for u in (e.actor_user_id, e.assignee_user_id)])
    return [
        RemediationEventOut(
            id=e.id,
            at=e.occurred_at,
            actor=users.get(e.actor_user_id) if e.actor_user_id else None,
            kind=e.kind,
            from_state=e.from_state,
            to_state=e.to_state,
            note=e.note,
            assignee_changed=e.assignee_changed,
            assignee=users.get(e.assignee_user_id) if e.assignee_user_id else None,
            dismissed_reason=e.dismissed_reason,
        )
        for e in rows
    ]


# ---------------------------------------------------------------- badges on other pages


def states_for(
    db: Session, org_id: uuid.UUID, finding_ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, str]:
    """finding id -> its remediation's state, for the findings that have one (one query)."""
    ids = sorted(set(finding_ids))
    if not ids:
        return {}
    rows = db.execute(
        select(Remediation.finding_id, Remediation.state).where(
            Remediation.organization_id == org_id, Remediation.finding_id.in_(ids)
        )
    ).all()
    return dict(rows)
