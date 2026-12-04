import hashlib
import hmac
import json
import re
from dataclasses import asdict, dataclass, field

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend.app.connectors.postgres_catalog import (
    _IDENTIFIER,
    MAX_COLUMNS_PER_RELATION,
    MAX_FOREIGN_KEYS,
    MAX_RELATIONS,
    MAX_TOTAL_COLUMNS,
    MAX_TYPE_NAME_LENGTH,
    DiscoveredCatalog,
    DiscoveredColumn,
    DiscoveredForeignKey,
    DiscoveredRelation,
    RelationName,
)

MAX_DOCUMENT_BYTES = 1024 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)


class CatalogDocumentRejected(ValueError):
    def __init__(self) -> None:
        super().__init__("Unsupported or corrupt schema document.")


@dataclass(frozen=True)
class CatalogDocument:
    payload: bytes = field(repr=False)
    content_sha256: str


class _Envelope(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    format_version: int = Field(ge=1, le=1)
    catalog: DiscoveredCatalog


def _identifier(value: object) -> bool:
    return isinstance(value, str) and _IDENTIFIER.fullmatch(value) is not None


def _relation_name(value: object) -> bool:
    return (
        type(value) is RelationName
        and _identifier(value.schema)
        and _identifier(value.table)
        and not value.schema.startswith("pg_")
        and value.schema != "information_schema"
    )


def _type_name(value: object) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= MAX_TYPE_NAME_LENGTH
        and not any(0xD800 <= ord(character) <= 0xDFFF for character in value)
    )


def _key_fields(value: tuple[str, ...], columns: set[str], *, empty: bool = False) -> None:
    if (
        type(value) is not tuple
        or not (0 if empty else 1) <= len(value) <= MAX_COLUMNS_PER_RELATION
        or any(not _identifier(name) or name not in columns for name in value)
        or len(set(value)) != len(value)
    ):
        raise CatalogDocumentRejected()


def _normalize(catalog: DiscoveredCatalog) -> DiscoveredCatalog:
    if (
        type(catalog) is not DiscoveredCatalog
        or type(catalog.relations) is not tuple
        or not 1 <= len(catalog.relations) <= MAX_RELATIONS
        or type(catalog.foreign_keys) is not tuple
        or len(catalog.foreign_keys) > MAX_FOREIGN_KEYS
    ):
        raise CatalogDocumentRejected()
    known: dict[RelationName, set[str]] = {}
    total = 0
    for relation in catalog.relations:
        if (
            type(relation) is not DiscoveredRelation
            or not _relation_name(relation.name)
            or relation.name in known
            or type(relation.columns) is not tuple
            or not 1 <= len(relation.columns) <= MAX_COLUMNS_PER_RELATION
        ):
            raise CatalogDocumentRejected()
        names: set[str] = set()
        for column in relation.columns:
            if (
                type(column) is not DiscoveredColumn
                or not _identifier(column.name)
                or column.name in names
                or not _type_name(column.type_name)
                or type(column.nullable) is not bool
            ):
                raise CatalogDocumentRejected()
            names.add(column.name)
        _key_fields(relation.primary_key, names, empty=True)
        known[relation.name] = names
        total += len(names)
    if total > MAX_TOTAL_COLUMNS:
        raise CatalogDocumentRejected()
    seen: set[tuple[RelationName, str]] = set()
    for key in catalog.foreign_keys:
        if (
            type(key) is not DiscoveredForeignKey
            or not _identifier(key.name)
            or not _relation_name(key.source)
            or not _relation_name(key.target)
            or key.source not in known
            or key.target not in known
            or (key.source, key.name) in seen
            or type(key.validated) is not bool
        ):
            raise CatalogDocumentRejected()
        _key_fields(key.source_columns, known[key.source])
        _key_fields(key.target_columns, known[key.target])
        if len(key.source_columns) != len(key.target_columns):
            raise CatalogDocumentRejected()
        seen.add((key.source, key.name))
    return DiscoveredCatalog(
        tuple(sorted(catalog.relations, key=lambda relation: relation.name)),
        tuple(sorted(catalog.foreign_keys, key=lambda key: (key.source, key.name))),
    )


def _canonical(catalog: DiscoveredCatalog) -> bytes:
    payload = json.dumps(
        {"format_version": 1, "catalog": asdict(_normalize(catalog))},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    if not 1 <= len(payload) <= MAX_DOCUMENT_BYTES:
        raise CatalogDocumentRejected()
    return payload


def encode_catalog_document(catalog: DiscoveredCatalog) -> CatalogDocument:
    """Canonical metadata only; digest is not a signature, source fence or SQL authorization."""
    payload = _canonical(catalog)
    return CatalogDocument(payload, hashlib.sha256(payload).hexdigest())


def decode_catalog_document(document: CatalogDocument) -> DiscoveredCatalog:
    if (
        type(document) is not CatalogDocument
        or type(document.payload) is not bytes
        or not 1 <= len(document.payload) <= MAX_DOCUMENT_BYTES
        or not isinstance(document.content_sha256, str)
        or _DIGEST.fullmatch(document.content_sha256) is None
        or not hmac.compare_digest(
            hashlib.sha256(document.payload).hexdigest(), document.content_sha256
        )
    ):
        raise CatalogDocumentRejected()
    try:
        catalog = _Envelope.model_validate_json(document.payload, strict=True).catalog
    except ValidationError:
        raise CatalogDocumentRejected() from None
    normalized = _normalize(catalog)
    if _canonical(normalized) != document.payload:
        raise CatalogDocumentRejected()
    return normalized
