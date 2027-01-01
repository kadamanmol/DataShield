"""Response of GET /v1/organizations/{org}/devices/{device}/explanations."""

import uuid
from typing import Literal

from pydantic import BaseModel, Field


class FindingExplanation(BaseModel):
    finding_id: uuid.UUID
    why: str
    fixes: list[str] = Field(default_factory=list)
    source: Literal["ai", "standard"]


class FixFirstItem(BaseModel):
    finding_id: uuid.UUID
    title: str
    action: str
    severity: Literal["high", "medium", "low"]


class DeviceExplanations(BaseModel):
    ai_enabled: bool  # a hosted model is set up on this server
    fix_first: list[FixFirstItem] = Field(default_factory=list)
    findings: list[FindingExplanation] = Field(default_factory=list)
