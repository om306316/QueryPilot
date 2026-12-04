import json
from dataclasses import replace

import pytest

from backend.app.connectors.catalog_document import encode_catalog_document
from backend.app.connectors.postgres_catalog import RelationName
from backend.app.security.catalog_columns import (
    CatalogPolicyRejected,
    RelationColumns,
    encode_column_policy,
    project_catalog,
)
from backend.tests.test_catalog_document import catalog

PARENT = RelationName("commerce", "parent")
CHILD = RelationName("commerce", "child")
ALL = (RelationColumns(PARENT, ("b", "a")), RelationColumns(CHILD, ("ref_a", "ref_b")))


def test_column_projection_preserves_physical_and_key_order_without_constraint_names() -> None:
    document = encode_catalog_document(catalog())
    policy = encode_column_policy(document, ALL)
    reordered = tuple(
        replace(relation, columns=tuple(reversed(relation.columns))) for relation in reversed(ALL)
    )
    assert encode_column_policy(document, reordered) == policy
    metadata = project_catalog(document, policy)
    assert [relation.name for relation in metadata.relations] == [CHILD, PARENT]
    assert [column.name for column in metadata.relations[0].columns] == ["ref_b", "ref_a"]
    assert metadata.relations[1].primary_key == ("a", "b")
    assert len(metadata.references) == 1
    reference = metadata.references[0]
    assert reference.source_columns == ("ref_a", "ref_b") and not reference.validated
    assert not hasattr(reference, "name")
    assert "reversed_fk" not in repr(metadata)


@pytest.mark.parametrize(
    "selection",
    [
        (RelationColumns(PARENT, ("a",)),),
        (RelationColumns(CHILD, ("ref_a", "ref_b")),),
        (RelationColumns(PARENT, ("a", "b")), RelationColumns(CHILD, ("ref_a",))),
        (RelationColumns(PARENT, ("a",)), RelationColumns(CHILD, ("ref_a", "ref_b"))),
    ],
)
def test_hidden_relations_and_key_components_are_never_disclosed_or_partially_invented(
    selection,
) -> None:
    document = encode_catalog_document(catalog())
    metadata = project_catalog(document, encode_column_policy(document, selection))
    expected = {relation.name: set(relation.columns) for relation in selection}
    assert {relation.name for relation in metadata.relations} == set(expected)
    for relation in metadata.relations:
        assert {column.name for column in relation.columns} == expected[relation.name]
        if relation.name == PARENT:
            assert relation.primary_key == (("a", "b") if expected[PARENT] == {"a", "b"} else ())
    assert metadata.references == ()


@pytest.mark.parametrize(
    "selection",
    [
        (),
        (ALL[0], ALL[0]),
        (RelationColumns(PARENT, ()),),
        (RelationColumns(PARENT, ("a", "a")),),
        (RelationColumns(PARENT, ("must_not_leak",)),),
        (RelationColumns(PARENT, ("*",)),),
        (RelationColumns(RelationName("private", "must_not_leak"), ("a",)),),
        (RelationColumns(PARENT, ["a"]),),
        (RelationColumns(RelationName([], "parent"), ("a",)),),
    ],
)
def test_invalid_or_nonexistent_column_selections_reject_whole_policy_without_echo(
    selection,
) -> None:
    with pytest.raises(CatalogPolicyRejected) as error:
        encode_column_policy(encode_catalog_document(catalog()), selection)
    assert str(error.value) == "Unsupported or invalid catalog column policy."


@pytest.mark.parametrize(
    "change",
    [
        "version",
        "boolean-version",
        "extra-root",
        "extra-relation",
        "duplicate-json",
        "formatting",
        "column-order",
        "unknown-column",
        "duplicate-column",
        "unknown-relation",
        "empty",
        "utf8",
        "oversize",
    ],
)
def test_stored_policy_is_strict_bounded_and_canonical_not_silently_normalized(change: str) -> None:
    document = encode_catalog_document(catalog())
    payload = encode_column_policy(document, ALL)
    raw = json.loads(payload)
    if change == "version":
        raw["format_version"] = 2
    elif change == "boolean-version":
        raw["format_version"] = True
    elif change == "extra-root":
        raw["must_not_leak"] = "denied"
    elif change == "extra-relation":
        raw["relations"][0]["must_not_leak"] = "denied"
    elif change == "column-order":
        raw["relations"][0]["columns"].reverse()
    elif change == "unknown-column":
        raw["relations"][0]["columns"][0] = "must_not_leak"
    elif change == "duplicate-column":
        raw["relations"][0]["columns"] = ["ref_a", "ref_a"]
    elif change == "unknown-relation":
        raw["relations"][0]["name"]["table"] = "must_not_leak"
    if change == "duplicate-json":
        payload = payload.replace(b'"format_version":1', b'"format_version":1,"format_version":1')
    elif change == "formatting":
        payload = json.dumps(raw, indent=2).encode()
    elif change == "empty":
        payload = b""
    elif change == "utf8":
        payload = b"\xff"
    elif change == "oversize":
        payload = b"x" * 262145
    else:
        payload = json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(CatalogPolicyRejected) as error:
        project_catalog(document, payload)
    assert str(error.value) == "Unsupported or invalid catalog column policy."
