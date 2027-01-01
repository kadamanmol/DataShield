"""Remediations (who is fixing which finding, and how far they got) and their append-only
history (migration 0008).

Tenant-owned like every other table: organization_id, forced RLS, no DELETE grant. A
remediation points at its finding through the tenant-scoped key (organization_id, id), so it
can never point at another tenant's finding; one remediation per finding. remediation_events
may only be read and inserted by the app role: the timeline is a record.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base

STATE_CHECK = "state IN ('open','in_progress','fixed_pending_verify','verified','dismissed')"
REASON_CHECK = (
    "dismissed_reason IS NULL OR dismissed_reason IN ('accepted_risk','false_positive','other')"
)


class Remediation(Base):
    __tablename__ = "remediations"
    __table_args__ = (
        UniqueConstraint("organization_id", "id", name="uq_remediations_org_id"),
        UniqueConstraint("organization_id", "finding_id", name="uq_remediations_org_finding"),
        ForeignKeyConstraint(
            ["organization_id", "finding_id"],
            ["findings.organization_id", "findings.id"],
            name="fk_remediations_finding",
        ),
        CheckConstraint(STATE_CHECK, name="state_valid"),
        CheckConstraint(REASON_CHECK, name="dismissed_reason_valid"),
        CheckConstraint(
            "(state = 'dismissed') = (dismissed_reason IS NOT NULL)",
            name="dismissed_reason_with_state",
        ),
        Index("ix_remediations_org_state", "organization_id", "state"),
        Index("ix_remediations_org_assignee", "organization_id", "assignee_user_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    finding_id: Mapped[uuid.UUID]
    state: Mapped[str] = mapped_column(String(30), default="open", server_default=text("'open'"))
    assignee_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    note: Mapped[str | None] = mapped_column(String(2000))
    dismissed_reason: Mapped[str | None] = mapped_column(String(30))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())
    verified_at: Mapped[datetime | None]


class RemediationEvent(Base):
    """One change of a remediation: by a person (actor_user_id) or by a scan (NULL)."""

    __tablename__ = "remediation_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "remediation_id"],
            ["remediations.organization_id", "remediations.id"],
            name="fk_remediation_events_remediation",
        ),
        CheckConstraint("kind IN ('created','updated','verified','reopened')", name="kind_valid"),
        CheckConstraint(
            "to_state IN ('open','in_progress','fixed_pending_verify','verified','dismissed')",
            name="to_state_valid",
        ),
        Index(
            "ix_remediation_events_org_remediation_time",
            "organization_id",
            "remediation_id",
            "occurred_at",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    remediation_id: Mapped[uuid.UUID]
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    occurred_at: Mapped[datetime] = mapped_column(server_default=func.now())
    kind: Mapped[str] = mapped_column(String(20))
    from_state: Mapped[str | None] = mapped_column(String(30))
    to_state: Mapped[str] = mapped_column(String(30))
    note: Mapped[str | None] = mapped_column(String(2000))
    assignee_changed: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    assignee_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    dismissed_reason: Mapped[str | None] = mapped_column(String(30))
