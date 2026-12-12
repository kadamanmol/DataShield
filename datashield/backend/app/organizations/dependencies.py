"""Tenant context resolution: the security-critical dependency.

The organization id (from the URL path or the X-Organization-ID selector header) is only a
*request to act as* that organization. It is honoured solely if the authenticated user has a
membership in it; only then is the transaction-local RLS context set. A non-member gets 404
(not 403) so organization ids cannot be enumerated.
"""

import uuid
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.auth.models import User
from app.database.session import get_db, set_org_context
from app.organizations.models import Membership
from app.organizations.roles import ROLE_RANK, Role


@dataclass
class TenantContext:
    db: Session
    user: User
    organization_id: uuid.UUID
    role: str
    request_id: str | None


def _parse(raw: str) -> uuid.UUID:
    try:
        return uuid.UUID(raw)
    except ValueError:
        raise HTTPException(404, "Organization not found") from None


def get_tenant(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    x_organization_id: str | None = Header(default=None),
) -> TenantContext:
    requested = {_parse(v) for v in (request.path_params.get("org_id"), x_organization_id) if v}
    if not requested:
        raise HTTPException(400, "Organization not specified")
    if len(requested) > 1:
        raise HTTPException(400, "Conflicting organization identifiers")
    org_id = requested.pop()

    role = db.execute(
        select(Membership.role).where(
            Membership.user_id == user.id, Membership.organization_id == org_id
        )
    ).scalar_one_or_none()
    if role is None:
        raise HTTPException(404, "Organization not found")

    set_org_context(db, org_id)
    return TenantContext(db, user, org_id, role, getattr(request.state, "request_id", None))


def require_role(minimum: Role):
    def dependency(ctx: TenantContext = Depends(get_tenant)) -> TenantContext:
        if ROLE_RANK[ctx.role] < ROLE_RANK[minimum]:
            raise HTTPException(403, "Insufficient role for this action")
        return ctx

    return dependency
