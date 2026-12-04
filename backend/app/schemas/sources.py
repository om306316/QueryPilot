from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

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
