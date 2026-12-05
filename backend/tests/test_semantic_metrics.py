import hashlib
from dataclasses import replace
from uuid import uuid4

import pytest
from pydantic import ValidationError

from backend.app.connectors.postgres_catalog import (
    DiscoveredCatalog,
    DiscoveredColumn,
    DiscoveredRelation,
    RelationName,
)
from backend.app.security.catalog_columns import CatalogMetadata
from backend.app.security.semantic_metrics import (
    MetricDraft,
    MetricRejected,
    decode_metric,
    encode_metric,
    validate_metric,
)
from backend.tests.test_foundation import Readiness, client_for, settings

RELATION = RelationName("ledger", "entries")


def catalog() -> DiscoveredCatalog:
    return DiscoveredCatalog(
        (
            DiscoveredRelation(
                RELATION,
                (
                    DiscoveredColumn("id", "bigint", False),
                    DiscoveredColumn("event_time", "timestamp with time zone", False),
                    DiscoveredColumn("amount", "numeric(18,2)", False),
                    DiscoveredColumn("currency", "text", False),
                    DiscoveredColumn("status", "text", False),
                    DiscoveredColumn("region", "text", False),
                ),
                ("id",),
            ),
        ),
        (),
    )


def definition(**changes) -> MetricDraft:
    return MetricDraft.model_validate(
        {
            "key": "captured_revenue",
            "description": (
                "USD captured payment events, by recognition timestamp. Synthetic definition."
            ),
            "relation": {"schema": "ledger", "table": "entries"},
            "grain": ["id"],
            "date_column": "event_time",
            "formula": {
                "operator": "sum",
                "column": "amount",
                "currency_column": "currency",
                "currency": "USD",
            },
            "dimensions": [{"name": "region", "column": "region"}],
            "filters": [{"column": "status", "equals": "captured"}],
        }
        | changes
    )


def test_metric_formula_is_canonical_typed_and_keeps_filter_strings_as_data() -> None:
    draft = definition(filters=[{"column": "status", "equals": "' OR 1=1--"}])
    payload = encode_metric(draft)
    assert decode_metric(payload, hashlib.sha256(payload).hexdigest()) == draft
    validate_metric(draft, CatalogMetadata(catalog().relations, ()))
    count = definition(formula={"operator": "count_rows"}, filters=[])
    validate_metric(count, CatalogMetadata(catalog().relations, ()))
    assert "' OR 1=1--" not in repr(draft)


@pytest.mark.parametrize(
    "changes",
    [
        {"format_version": True},
        {"formula": {"operator": "sql", "expression": "DROP TABLE entries"}},
        {"formula": {"operator": "sum", "column": "amount", "currency": "USD"}},
        {
            "dimensions": [
                {"name": "region", "column": "region"},
                {"name": "region", "column": "status"},
            ]
        },
        {"filters": [{"column": "currency", "equals": "USD"}]},
        {"grain": ["id", "id"]},
    ],
)
def test_metric_payload_rejects_executable_ambiguous_and_duplicate_definitions(changes) -> None:
    with pytest.raises(ValidationError):
        definition(**changes)


@pytest.mark.parametrize(
    "name, kind",
    [
        ("amount", "double precision"),
        ("amount", "bigint"),
        ("amount", "numeric(40,2)"),
        ("currency", "integer"),
        ("event_time", "timestamp without time zone"),
        ("status", "bigint"),
    ],
)
def test_metric_catalog_type_binding_rejects_lossy_or_ambiguous_source_types(name, kind) -> None:
    relation = catalog().relations[0]
    changed = replace(
        relation,
        columns=tuple(
            replace(column, type_name=kind) if column.name == name else column
            for column in relation.columns
        ),
    )
    with pytest.raises(MetricRejected):
        validate_metric(definition(), CatalogMetadata((changed,), ()))


def test_metric_rejects_hidden_columns_unverified_grain_and_noncanonical_history() -> None:
    relation = catalog().relations[0]
    hidden = replace(relation, columns=tuple(c for c in relation.columns if c.name != "amount"))
    for metadata in (
        CatalogMetadata((hidden,), ()),
        CatalogMetadata((replace(relation, primary_key=()),), ()),
    ):
        with pytest.raises(MetricRejected):
            validate_metric(definition(), metadata)
    payload = encode_metric(definition())
    for value, digest in (
        (payload, "0" * 64),
        (b" " + payload, hashlib.sha256(b" " + payload).hexdigest()),
    ):
        with pytest.raises(MetricRejected):
            decode_metric(value, digest)


def test_metric_rejects_oversized_canonical_unicode_context() -> None:
    draft = definition(
        description="\U0001f600" * 512,
        filters=[
            {"column": column, "equals": "\U0001f600" * 128}
            for column in ("status", "region", "id", "event_time")
        ],
    )
    with pytest.raises(MetricRejected):
        encode_metric(draft)


@pytest.mark.anyio
async def test_metric_http_gate_defaults_closed() -> None:
    async with client_for(settings(), Readiness(True)) as client:
        path = f"/api/v1/data-sources/{uuid4()}/metrics"
        assert (await client.get(path + "/captured_revenue")).status_code == 404
        assert (await client.post(path, json={})).status_code == 404
    with pytest.raises(ValidationError):
        settings(semantic_catalog_enabled=True)
