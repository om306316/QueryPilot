from datetime import datetime
from uuid import UUID

from pydantic import BaseModel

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
