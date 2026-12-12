import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator

from app.organizations.roles import Role


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)

    @field_validator("name")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if len(v) < 2:
            raise ValueError("name too short")
        return v


class OrganizationOut(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    is_synthetic: bool
    role: Role  # the caller's role in this organization


class MemberAdd(BaseModel):
    email: EmailStr
    role: Role = Role.VIEWER

    @field_validator("email")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    full_name: str | None
    role: Role
    joined_at: datetime


class AuditLogOut(BaseModel):
    id: uuid.UUID
    occurred_at: datetime
    actor_user_id: uuid.UUID | None
    action: str
    target_type: str | None
    target_id: str | None
    details: dict
    request_id: str | None
