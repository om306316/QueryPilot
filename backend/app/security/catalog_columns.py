import json
from dataclasses import asdict, dataclass

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend.app.connectors.catalog_document import CatalogDocument, decode_catalog_document
from backend.app.connectors.postgres_catalog import (
    MAX_RELATIONS,
    DiscoveredCatalog,
    DiscoveredRelation,
    RelationName,
)

MAX_COLUMN_POLICY_BYTES = 262144


class CatalogPolicyRejected(ValueError):
    def __init__(self) -> None:
        super().__init__("Unsupported or invalid catalog column policy.")


@dataclass(frozen=True)
class RelationColumns:
    name: RelationName
    columns: tuple[str, ...]


@dataclass(frozen=True)
class VisibleReference:
    source: RelationName
    source_columns: tuple[str, ...]
    target: RelationName
    target_columns: tuple[str, ...]
    validated: bool


@dataclass(frozen=True)
class CatalogMetadata:
    """Grant-filtered untrusted metadata only; never SQL admission or row authority."""

    relations: tuple[DiscoveredRelation, ...]
    references: tuple[VisibleReference, ...]


class _Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    format_version: int = Field(ge=1, le=1)
    relations: tuple[RelationColumns, ...]


def _selection(
    catalog: DiscoveredCatalog, selection: tuple[RelationColumns, ...]
) -> tuple[RelationColumns, ...]:
    if type(selection) is not tuple or not 1 <= len(selection) <= MAX_RELATIONS:
        raise CatalogPolicyRejected()
    known = {
        relation.name: {column.name for column in relation.columns}
        for relation in catalog.relations
    }
    seen: set[RelationName] = set()
    for relation in selection:
        if (
            type(relation) is not RelationColumns
            or type(relation.name) is not RelationName
            or type(relation.name.schema) is not str
            or type(relation.name.table) is not str
            or relation.name not in known
            or relation.name in seen
            or type(relation.columns) is not tuple
            or not 1 <= len(relation.columns) <= len(known[relation.name])
            or any(
                type(name) is not str or name not in known[relation.name]
                for name in relation.columns
            )
            or len(set(relation.columns)) != len(relation.columns)
        ):
            raise CatalogPolicyRejected()
        seen.add(relation.name)
    return tuple(
        RelationColumns(relation.name, tuple(sorted(relation.columns)))
        for relation in sorted(selection, key=lambda relation: relation.name)
    )


def _encode(selection: tuple[RelationColumns, ...]) -> bytes:
    payload = json.dumps(
        {"format_version": 1, "relations": [asdict(relation) for relation in selection]},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    if not 1 <= len(payload) <= MAX_COLUMN_POLICY_BYTES:
        raise CatalogPolicyRejected()
    return payload


def encode_column_policy(
    document: CatalogDocument, selection: tuple[RelationColumns, ...]
) -> bytes:
    return _encode(_selection(decode_catalog_document(document), selection))


def project_catalog(document: CatalogDocument, policy: bytes) -> CatalogMetadata:
    if type(policy) is not bytes or not 1 <= len(policy) <= MAX_COLUMN_POLICY_BYTES:
        raise CatalogPolicyRejected()
    catalog = decode_catalog_document(document)
    try:
        parsed = _Policy.model_validate_json(policy, strict=True)
    except ValidationError:
        raise CatalogPolicyRejected() from None
    selection = _selection(catalog, parsed.relations)
    if _encode(selection) != policy:
        raise CatalogPolicyRejected()
    allowed = {relation.name: set(relation.columns) for relation in selection}
    relations = tuple(
        DiscoveredRelation(
            relation.name,
            tuple(column for column in relation.columns if column.name in allowed[relation.name]),
            (relation.primary_key if set(relation.primary_key) <= allowed[relation.name] else ()),
        )
        for relation in catalog.relations
        if relation.name in allowed
    )
    references = tuple(
        VisibleReference(
            key.source, key.source_columns, key.target, key.target_columns, key.validated
        )
        for key in catalog.foreign_keys
        if key.source in allowed
        and key.target in allowed
        and set(key.source_columns) <= allowed[key.source]
        and set(key.target_columns) <= allowed[key.target]
    )
    return CatalogMetadata(relations, references)
