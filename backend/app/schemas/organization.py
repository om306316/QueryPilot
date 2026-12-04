from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool

from backend.app.security.authorization import Role


class OrganizationData(BaseModel):
    id: UUID
    name: str
    created_at: datetime


class MemberData(BaseModel):
    id: UUID
    user_id: UUID
    role: Role
    enabled: bool
    revision: int


class MemberUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Role
    enabled: StrictBool
    expected_revision: int = Field(ge=1, strict=True)


class MembersPreview(BaseModel):
    items: list[MemberData]
    has_more: bool


class AuditData(BaseModel):
    id: UUID
    actor_membership_id: UUID
    action: str
    outcome: str
    resource_id: UUID | None
    created_at: datetime


class AuditPreview(BaseModel):
    items: list[AuditData]
    has_more: bool
