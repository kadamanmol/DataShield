import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.devices.security import load_public_key

Platform = Literal["macos", "windows", "linux"]


class EnrollmentTokenOut(BaseModel):
    id: uuid.UUID
    token: str  # shown once; only its hash is stored
    expires_at: datetime


class DeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    platform: str
    os_version: str | None
    agent_version: str | None
    status: str
    enrolled_at: datetime
    last_seen_at: datetime | None
    revoked_at: datetime | None


class EnrollRequest(BaseModel):
    enrollment_token: str = Field(min_length=10, max_length=200)
    public_key: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=200)
    platform: Platform
    os_version: str | None = Field(default=None, max_length=100)
    agent_version: str | None = Field(default=None, max_length=50)

    @field_validator("public_key")
    @classmethod
    def _valid_key(cls, v: str) -> str:
        load_public_key(v)  # ValueError -> 422 before the token is touched
        return v


class EnrollResponse(BaseModel):
    device_id: uuid.UUID
    credential_id: uuid.UUID
    organization_id: uuid.UUID


class HeartbeatRequest(BaseModel):
    os_version: str | None = Field(default=None, max_length=100)
    agent_version: str | None = Field(default=None, max_length=50)


class HeartbeatResponse(BaseModel):
    status: str = "ok"
    server_time: datetime
