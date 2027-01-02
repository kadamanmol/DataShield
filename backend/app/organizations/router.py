import re
import secrets
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import service as audit
from app.audit.models import AuditLog
from app.auth.dependencies import get_current_user
from app.auth.models import User
from app.common.pagination import Page
from app.database.session import get_db, set_org_context
from app.organizations.dependencies import TenantContext, get_tenant, require_role
from app.organizations.models import Membership, Organization
from app.organizations.roles import ROLE_RANK, Role
from app.organizations.schemas import (
    AuditLogOut,
    MemberAdd,
    MemberOut,
    OrganizationCreate,
    OrganizationOut,
)

router = APIRouter(prefix="/organizations", tags=["organizations"])


def _slug(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60] or "org"
    return f"{base}-{secrets.token_hex(3)}"


def _out(org: Organization, role: str) -> OrganizationOut:
    return OrganizationOut(
        id=org.id, name=org.name, slug=org.slug, is_synthetic=org.is_synthetic, role=Role(role)
    )


@router.post("", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
def create_organization(
    body: OrganizationCreate,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> OrganizationOut:
    # The server mints the id, so the caller cannot pick (or collide with) another tenant.
    org_id = uuid.uuid4()
    set_org_context(db, org_id)
    org = Organization(id=org_id, name=body.name, slug=_slug(body.name))
    db.add(org)
    db.flush()
    db.add(Membership(organization_id=org_id, user_id=user.id, role=Role.OWNER))
    audit.record(
        db,
        organization_id=org_id,
        actor_user_id=user.id,
        action="organization.created",
        target_type="organization",
        target_id=str(org_id),
        details={"name": org.name},
        request_id=getattr(request.state, "request_id", None),
    )
    db.commit()
    return _out(org, Role.OWNER)


@router.get("", response_model=list[OrganizationOut])
def list_my_organizations(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> list[OrganizationOut]:
    rows = db.execute(
        select(Organization, Membership.role)
        .join(Membership, Membership.organization_id == Organization.id)
        .where(Membership.user_id == user.id)
        .order_by(Organization.name)
    ).all()
    return [_out(o, r) for o, r in rows]


@router.get("/{org_id}", response_model=OrganizationOut)
def get_organization(ctx: TenantContext = Depends(get_tenant)) -> OrganizationOut:
    org = ctx.db.execute(
        select(Organization).where(Organization.id == ctx.organization_id)
    ).scalar_one()
    return _out(org, ctx.role)


@router.get("/{org_id}/members", response_model=list[MemberOut])
def list_members(
    page: Page = Depends(), ctx: TenantContext = Depends(get_tenant)
) -> list[MemberOut]:
    """Oldest member first, one page at a time (app.common.pagination)."""
    rows = page.by_time(
        ctx.db,
        f"members:{ctx.organization_id}",
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.organization_id == ctx.organization_id),
        (Membership.created_at, Membership.id),
        lambda r: (r.Membership.created_at, r.Membership.id),
    )
    return [
        MemberOut(
            user_id=u.id,
            email=u.email,
            full_name=u.full_name,
            role=Role(m.role),
            joined_at=m.created_at,
        )
        for m, u in rows
    ]


@router.post("/{org_id}/members", response_model=MemberOut, status_code=status.HTTP_201_CREATED)
def add_member(
    body: MemberAdd, ctx: TenantContext = Depends(require_role(Role.ADMIN))
) -> MemberOut:
    # Owners may grant any role; admins may only grant roles strictly below their own.
    if ctx.role != Role.OWNER and ROLE_RANK[body.role] >= ROLE_RANK[ctx.role]:
        raise HTTPException(403, "You cannot grant a role equal to or above your own")
    target = ctx.db.execute(select(User).where(User.email == body.email)).scalar_one_or_none()
    if target is None or not target.is_active:
        raise HTTPException(404, "No active user with that email")  # invitation flow comes later
    membership = Membership(organization_id=ctx.organization_id, user_id=target.id, role=body.role)
    ctx.db.add(membership)
    try:
        ctx.db.flush()
    except IntegrityError:
        ctx.db.rollback()
        raise HTTPException(409, "User is already a member") from None
    audit.record(
        ctx.db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        action="member.added",
        target_type="user",
        target_id=str(target.id),
        details={"role": body.role.value},
        request_id=ctx.request_id,
    )
    ctx.db.commit()
    return MemberOut(
        user_id=target.id,
        email=target.email,
        full_name=target.full_name,
        role=body.role,
        joined_at=membership.created_at,
    )


@router.get("/{org_id}/audit-logs", response_model=list[AuditLogOut])
def list_audit_logs(
    limit: int = 50, ctx: TenantContext = Depends(require_role(Role.ADMIN))
) -> list[AuditLog]:
    limit = max(1, min(limit, 200))
    return list(
        ctx.db.execute(
            select(AuditLog)
            .where(AuditLog.organization_id == ctx.organization_id)
            .order_by(AuditLog.occurred_at.desc())
            .limit(limit)
        ).scalars()
    )
