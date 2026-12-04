from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

KeyScope = Literal["organization.read", "members.read", "audit.read"]


class KeyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
    scopes: frozenset[KeyScope] = Field(min_length=1, max_length=3)
    lifetime_days: int = Field(default=30, ge=1, le=90, strict=True)


class KeyRotate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_revision: int = Field(ge=1, strict=True)


class KeyData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    creator_membership_id: UUID
    name: str
    prefix: str
    scopes: list[KeyScope]
    revision: int
    created_at: datetime
    expires_at: datetime


class KeyIssued(BaseModel):
    key: KeyData
    secret: str = Field(repr=False)


class KeyList(BaseModel):
    items: list[KeyData]
