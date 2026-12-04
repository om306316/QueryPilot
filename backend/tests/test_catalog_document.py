import hashlib
import json
from dataclasses import asdict, replace

import pytest

from backend.app.connectors.catalog_document import (
    CatalogDocument,
    CatalogDocumentRejected,
    decode_catalog_document,
    encode_catalog_document,
)
from backend.app.connectors.postgres_catalog import (
    DiscoveredCatalog,
    DiscoveredColumn,
    DiscoveredForeignKey,
    DiscoveredRelation,
    RelationName,
)


def catalog() -> DiscoveredCatalog:
    parent, child = RelationName("commerce", "parent"), RelationName("commerce", "child")
    return DiscoveredCatalog(
        (
            DiscoveredRelation(
                parent,
                (DiscoveredColumn("a", "bigint", False), DiscoveredColumn("b", "bigint", False)),
                ("a", "b"),
            ),
            DiscoveredRelation(
                child,
                (
                    DiscoveredColumn("ref_b", "bigint", True),
                    DiscoveredColumn("ref_a", "bigint", True),
                ),
                (),
            ),
        ),
        (
            DiscoveredForeignKey(
                "reversed_fk", child, ("ref_a", "ref_b"), parent, ("a", "b"), False
            ),
        ),
    )


def hashed_document(payload: bytes) -> CatalogDocument:
    return CatalogDocument(payload, hashlib.sha256(payload).hexdigest())


def test_canonical_round_trip_normalizes_inventory_order_without_sorting_key_or_column_order() -> (
    None
):
    source = catalog()
    document = encode_catalog_document(source)
    assert (
        encode_catalog_document(replace(source, relations=tuple(reversed(source.relations))))
        == document
    )
    decoded = decode_catalog_document(document)
    assert [item.name.table for item in decoded.relations] == ["child", "parent"]
    assert [column.name for column in decoded.relations[0].columns] == ["ref_b", "ref_a"]
    assert decoded.relations[1].primary_key == ("a", "b")
    assert decoded.foreign_keys == source.foreign_keys
    assert encode_catalog_document(decoded) == document
    assert b" " not in document.payload
    assert "commerce" not in repr(document)
    changed = replace(source.relations[0], columns=tuple(reversed(source.relations[0].columns)))
    assert (
        encode_catalog_document(replace(source, relations=(changed, source.relations[1])))
        != document
    )


@pytest.mark.parametrize(
    "change",
    [
        {"payload": b"changed"},
        {"content_sha256": "0" * 64},
        {"content_sha256": "A" * 64},
        {"payload": b""},
        {"payload": b"x" * 1_048_577},
    ],
)
def test_corrupt_mismatched_noncanonical_or_oversized_document_denies(
    change: dict[str, object],
) -> None:
    with pytest.raises(CatalogDocumentRejected):
        decode_catalog_document(replace(encode_catalog_document(catalog()), **change))


@pytest.mark.parametrize(
    "kind",
    [
        "pretty",
        "extra-root",
        "extra-column",
        "duplicate-key",
        "unknown-version",
        "boolean-version",
        "nullable-int",
        "inventory-order",
    ],
)
def test_recomputed_digest_does_not_make_unsupported_structure_canonical_or_well_typed(
    kind: str,
) -> None:
    document = encode_catalog_document(catalog())
    raw = json.loads(document.payload)
    if kind == "pretty":
        payload = json.dumps(raw, indent=2).encode()
    elif kind == "duplicate-key":
        payload = document.payload.replace(
            b'"format_version":1', b'"format_version":1,"format_version":1'
        )
    else:
        if kind == "extra-root":
            raw["unknown"] = "must-not-be-echoed"
        elif kind == "extra-column":
            raw["catalog"]["relations"][0]["columns"][0]["unknown"] = "must-not-be-echoed"
        elif kind == "unknown-version":
            raw["format_version"] = 2
        elif kind == "boolean-version":
            raw["format_version"] = True
        elif kind == "inventory-order":
            raw["catalog"]["relations"].reverse()
        else:
            raw["catalog"]["relations"][0]["columns"][0]["nullable"] = 0
        payload = json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(CatalogDocumentRejected) as error:
        decode_catalog_document(hashed_document(payload))
    assert str(error.value) == "Unsupported or corrupt schema document."


@pytest.mark.parametrize(
    "kind",
    [
        "duplicate-relation",
        "duplicate-column",
        "system-schema",
        "invalid-name",
        "primary-key",
        "duplicate-primary-key",
        "foreign-target",
        "foreign-columns",
        "foreign-arity",
        "duplicate-key-column",
        "duplicate-foreign-key",
        "surrogate",
    ],
)
def test_invalid_metadata_graph_cannot_be_encoded_or_made_valid_by_recomputing_digest(
    kind: str,
) -> None:
    source = catalog()
    parent, child = source.relations
    key = source.foreign_keys[0]
    if kind == "duplicate-relation":
        source = replace(source, relations=(parent, parent))
    elif kind == "duplicate-column":
        source = replace(
            source, relations=(replace(parent, columns=(parent.columns[0],) * 2), child)
        )
    elif kind == "system-schema":
        source = replace(
            source, relations=(replace(parent, name=RelationName("pg_catalog", "parent")), child)
        )
    elif kind == "invalid-name":
        source = replace(
            source, relations=(replace(parent, name=RelationName("commerce", "parent\n")), child)
        )
    elif kind == "primary-key":
        source = replace(source, relations=(replace(parent, primary_key=("missing",)), child))
    elif kind == "duplicate-primary-key":
        source = replace(source, relations=(replace(parent, primary_key=("a", "a")), child))
    elif kind == "foreign-target":
        source = replace(
            source, foreign_keys=(replace(key, target=RelationName("elsewhere", "parent")),)
        )
    elif kind == "foreign-columns":
        source = replace(source, foreign_keys=(replace(key, source_columns=("missing", "ref_b")),))
    elif kind == "foreign-arity":
        source = replace(source, foreign_keys=(replace(key, target_columns=("a",)),))
    elif kind == "duplicate-key-column":
        source = replace(source, foreign_keys=(replace(key, source_columns=("ref_a", "ref_a")),))
    elif kind == "duplicate-foreign-key":
        source = replace(source, foreign_keys=(key, key))
    else:
        column = replace(parent.columns[0], type_name="\ud800")
        source = replace(
            source, relations=(replace(parent, columns=(column, parent.columns[1])), child)
        )
    with pytest.raises(CatalogDocumentRejected):
        encode_catalog_document(source)
    forged_payload = json.dumps(
        {"format_version": 1, "catalog": asdict(source)}, sort_keys=True, separators=(",", ":")
    ).encode("ascii")
    with pytest.raises(CatalogDocumentRejected):
        decode_catalog_document(hashed_document(forged_payload))


@pytest.mark.parametrize("payload", [b"{", b"[]", b"\xff", b'{"must-not-be-echoed":1}'])
def test_malformed_or_wrong_root_json_never_echoes_the_document(payload: bytes) -> None:
    with pytest.raises(CatalogDocumentRejected) as error:
        decode_catalog_document(hashed_document(payload))
    assert str(error.value) == "Unsupported or corrupt schema document."


def sized_catalog(target_bytes: int) -> DiscoveredCatalog:
    source = DiscoveredCatalog(
        tuple(
            DiscoveredRelation(
                RelationName("commerce", f"t_{table}"),
                tuple(DiscoveredColumn(f"c_{column}", "X" * 256, True) for column in range(512)),
                (),
            )
            for table in range(4)
        ),
        (),
    )
    difference = target_bytes - len(encode_catalog_document(source).payload)
    emoji = difference % 5
    accents = (difference - 11 * emoji) // 5
    assert difference > 44 and accents + emoji < 2048 * 256
    replacements = iter("\U0001f600" * emoji + "\u00e9" * accents)
    relations = tuple(
        replace(
            relation,
            columns=tuple(
                replace(column, type_name="".join(next(replacements, "X") for _ in range(256)))
                for column in relation.columns
            ),
        )
        for relation in source.relations
    )
    return replace(source, relations=relations)


def test_exact_canonical_byte_ceiling_counts_escaped_non_ascii_bytes_not_python_characters() -> (
    None
):
    maximum = encode_catalog_document(sized_catalog(1_048_576))
    assert len(maximum.payload) == 1_048_576
    assert encode_catalog_document(decode_catalog_document(maximum)) == maximum
    with pytest.raises(CatalogDocumentRejected):
        encode_catalog_document(sized_catalog(1_048_577))
