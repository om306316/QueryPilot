from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from backend.app.connectors.postgres_catalog import MAX_RELATIONS, RelationName
from backend.app.security.catalog_columns import RelationColumns


class CatalogRelationName(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True)

    schema_name: str = Field(alias="schema", pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$", strict=True)
    table: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$", strict=True)


class CatalogColumnSelection(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    name: CatalogRelationName
    columns: list[str] = Field(min_length=1, max_length=512)

    @model_validator(mode="after")
    def validate_columns(self) -> "CatalogColumnSelection":
        if len(set(self.columns)) != len(self.columns) or any(
            not 1 <= len(name) <= 63 or not name.isascii() for name in self.columns
        ):
            raise ValueError("Column selection is invalid")
        return self


class CatalogColumnGrantInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    membership_id: UUID
    selection: list[CatalogColumnSelection] = Field(min_length=1, max_length=MAX_RELATIONS)
    expected_revision: int = Field(ge=0, strict=True)
    expected_eligibility_revision: int = Field(ge=1, strict=True)
    expected_catalog_version_id: UUID

    @model_validator(mode="after")
    def validate_selection(self) -> "CatalogColumnGrantInput":
        if (
            len({(row.name.schema_name, row.name.table) for row in self.selection})
            != len(self.selection)
            or sum(len(row.columns) for row in self.selection) > 2048
        ):
            raise ValueError("Relation selection is invalid")
        return self

    def selected_columns(self) -> tuple[RelationColumns, ...]:
        return tuple(
            RelationColumns(RelationName(row.name.schema_name, row.name.table), tuple(row.columns))
            for row in self.selection
        )


class CatalogColumnPolicyData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    source_id: UUID
    membership_id: UUID
    scope: Literal["catalog.read"]
    enabled: bool
    revision: int
    eligibility_revision: int
    catalog_version_id: UUID


class CatalogColumnData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: str
    type_name: str
    nullable: bool


class CatalogRelationData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: CatalogRelationName
    columns: list[CatalogColumnData]
    primary_key: list[str]


class CatalogReferenceData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    source: CatalogRelationName
    source_columns: list[str]
    target: CatalogRelationName
    target_columns: list[str]
    validated: bool


class CatalogMetadataData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    relations: list[CatalogRelationData]
    references: list[CatalogReferenceData]
