import hashlib
import json
import re
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from backend.app.connectors.postgres_catalog import RelationName
from backend.app.security.catalog_columns import CatalogMetadata

MetricIdentifier = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,62}$")]
ColumnIdentifier = Annotated[str, Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")]
MAX_METRIC_BYTES = 8192
MAX_METRICS_PER_SOURCE = 32
MAX_METRIC_VERSIONS = 20


class MetricRejected(ValueError):
    def __init__(self) -> None:
        super().__init__("Metric definition is unsupported or invalid.")


class _Value(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)


class MetricRelation(_Value):
    schema_name: ColumnIdentifier = Field(alias="schema")
    table: ColumnIdentifier


class SumFormula(_Value):
    operator: Literal["sum"]
    column: ColumnIdentifier
    currency_column: ColumnIdentifier
    currency: Annotated[str, Field(pattern=r"^[A-Z]{3}$")]


class CountFormula(_Value):
    operator: Literal["count_rows"]


MetricFormula = Annotated[SumFormula | CountFormula, Field(discriminator="operator")]


class MetricDimension(_Value):
    name: MetricIdentifier
    column: ColumnIdentifier


class MetricFilter(_Value):
    column: ColumnIdentifier
    equals: str = Field(min_length=1, max_length=128, repr=False)


class MetricDraft(_Value):
    format_version: Literal[1] = 1
    key: MetricIdentifier
    description: str = Field(min_length=1, max_length=512, repr=False)
    relation: MetricRelation
    grain: tuple[ColumnIdentifier, ...] = Field(min_length=1, max_length=8)
    date_column: ColumnIdentifier
    formula: MetricFormula
    dimensions: tuple[MetricDimension, ...] = Field(default=(), max_length=4)
    filters: tuple[MetricFilter, ...] = Field(default=(), max_length=4)

    @field_validator("grain", "dimensions", "filters", mode="before")
    @classmethod
    def json_sequences(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @field_validator("format_version", mode="before")
    @classmethod
    def integer_version(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("Metric format version must be an integer")
        return value

    @model_validator(mode="after")
    def unique_bindings(self) -> Self:
        if (
            not self.description.strip()
            or len(set(self.grain)) != len(self.grain)
            or len({item.name for item in self.dimensions}) != len(self.dimensions)
            or len({item.column for item in self.dimensions}) != len(self.dimensions)
            or len({item.column for item in self.filters}) != len(self.filters)
            or (
                isinstance(self.formula, SumFormula)
                and self.formula.currency_column in {item.column for item in self.filters}
            )
        ):
            raise ValueError("Metric bindings must be explicit and unique")
        return self


def encode_metric(draft: MetricDraft) -> bytes:
    payload = json.dumps(
        draft.model_dump(mode="json", by_alias=True),
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    if not 1 <= len(payload) <= MAX_METRIC_BYTES:
        raise MetricRejected()
    try:
        MetricDraft.model_validate_json(payload, strict=True)
    except ValidationError:
        raise MetricRejected() from None
    return payload


def decode_metric(payload: bytes, digest: str) -> MetricDraft:
    if (
        type(payload) is not bytes
        or not 1 <= len(payload) <= MAX_METRIC_BYTES
        or hashlib.sha256(payload).hexdigest() != digest
    ):
        raise MetricRejected()
    try:
        draft = MetricDraft.model_validate_json(payload, strict=True)
    except ValidationError:
        raise MetricRejected() from None
    if encode_metric(draft) != payload:
        raise MetricRejected()
    return draft


def validate_metric(draft: MetricDraft, metadata: CatalogMetadata) -> None:
    relation = next(
        (
            item
            for item in metadata.relations
            if item.name == RelationName(draft.relation.schema_name, draft.relation.table)
        ),
        None,
    )
    if relation is None or draft.grain != relation.primary_key:
        raise MetricRejected()
    columns = {column.name: column for column in relation.columns}
    names = {draft.date_column, *draft.grain}
    names.update(item.column for item in draft.dimensions)
    names.update(item.column for item in draft.filters)
    if isinstance(draft.formula, SumFormula):
        names.update((draft.formula.column, draft.formula.currency_column))
    if not names <= columns.keys():
        raise MetricRejected()
    for item in draft.filters:
        if (
            re.fullmatch(
                r"text|character varying(?:\([1-9][0-9]*\))?", columns[item.column].type_name
            )
            is None
        ):
            raise MetricRejected()
    if (
        re.fullmatch(
            r"timestamp(?:\([0-6]\))? with time zone", columns[draft.date_column].type_name
        )
        is None
    ):
        raise MetricRejected()
    if isinstance(draft.formula, SumFormula):
        amount = columns[draft.formula.column].type_name
        numeric = re.fullmatch(r"(?:numeric|decimal)(?:\(([1-9][0-9]?),([0-9]+)\))?", amount)
        if numeric is None or (numeric[1] and not 0 <= int(numeric[2]) <= int(numeric[1]) <= 38):
            raise MetricRejected()
        if (
            re.fullmatch(
                r"text|character varying(?:\([1-9][0-9]*\))?",
                columns[draft.formula.currency_column].type_name,
            )
            is None
        ):
            raise MetricRejected()
