from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from backend.app.security.source_policy import SourceScope
from backend.app.services.source_credentials import PostgresCredentials


class SourceData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    dialect: Literal["postgresql"]
    revision: int
    credential_version_id: UUID
    created_at: datetime
    revoked_at: datetime | None
    connection_state: Literal["unverified"]


class SourceList(BaseModel):
    items: list[SourceData]


class SourceRotateInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    expected_revision: int = Field(ge=1, strict=True)
    credentials: PostgresCredentials = Field(repr=False)


class SourceGrantInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    membership_id: UUID
    scope: SourceScope
    enabled: bool = Field(strict=True)
    expected_revision: int = Field(ge=0, strict=True)
    expected_membership_revision: int = Field(ge=1, strict=True)
    expected_source_revision: int = Field(ge=1, strict=True)


class SourceGrantData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    source_id: UUID
    membership_id: UUID
    scope: SourceScope
    enabled: bool
    revision: int
    membership_revision: int
    source_revision: int


class SourceGrantList(BaseModel):
    items: list[SourceGrantData]
