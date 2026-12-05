import asyncio
from contextlib import asynccontextmanager
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from ai_engine.sql.admission import AuthorizedRelation, admit_postgres
from ai_engine.sql.explain import assess_postgres_explain
from backend.app.connectors.postgres_catalog import RelationName
from backend.app.connectors.postgres_query_reader import (
    MAX_RESULT_BYTES,
    SourceQueryResult,
    SourceResultRejected,
    encode_result_row,
    read_postgres_scoped_query,
)
from backend.app.connectors.postgres_row_scope import SourceRowScope


def selection():
    relation = AuthorizedRelation(uuid4(), "commerce", "scoped_entries", frozenset({"value"}))
    scope = SourceRowScope(
        RelationName("commerce", "scoped_entries"), "reader", "tenant", "tenant_id", uuid4()
    )
    return relation, scope, admit_postgres("SELECT value FROM commerce.scoped_entries", relation)


def estimate():
    return assess_postgres_explain(
        b'[{"Plan":{"Node Type":"Seq Scan","Total Cost":1.0,"Plan Rows":32,"Plan Width":8}}]'
    )


@pytest.mark.parametrize("value", ["A" * 4097, b"binary", uuid4(), float("inf"), Decimal("NaN")])
def test_unbounded_or_unsupported_result_cells_reject_without_coercion(value):
    with pytest.raises(SourceResultRejected):
        encode_result_row((value,), ("value",))


def test_wrong_output_width_is_not_filled_or_silently_dropped():
    with pytest.raises(SourceResultRejected):
        encode_result_row((1, 2), ("value",))


@pytest.mark.parametrize("overshoot", [0, 1])
def test_complete_source_result_bytes_accept_exact_cap_and_reject_one_extra(monkeypatch, overshoot):
    relation, scope, admission = selection()
    assessed = estimate()
    base_rows = [("A" * 4096,)] * 31 + [("",)]
    encoded = tuple(encode_result_row(row, ("value",))[0] for row in base_rows)
    prototype = SourceQueryResult(
        sql_sha256=admission.sql_sha256,
        estimate=assessed,
        columns=("value",),
        rows=encoded,
    )
    padding = MAX_RESULT_BYTES - len(prototype.model_dump_json().encode("utf-8"))
    assert 0 < padding < 4096
    base_rows[-1] = ("A" * (padding + overshoot),)

    @asynccontextmanager
    async def scoped(*_):
        yield None

    monkeypatch.setattr(
        "backend.app.connectors.postgres_query_reader.postgres_row_scoped_transaction", scoped
    )
    monkeypatch.setattr(
        "backend.app.connectors.postgres_query_reader.assess_admitted_statement",
        AsyncMock(return_value=assessed),
    )
    cursor = MagicMock()
    cursor.__aenter__ = AsyncMock(return_value=cursor)
    cursor.__aexit__ = AsyncMock(return_value=False)
    cursor.execute = AsyncMock()
    cursor.description = (SimpleNamespace(name="value"),)
    cursor.fetchmany = AsyncMock(side_effect=[base_rows, []])
    connection = MagicMock()
    connection.cursor.return_value = cursor
    if overshoot:
        with pytest.raises(SourceResultRejected):
            asyncio.run(read_postgres_scoped_query(connection, admission, relation, scope))
    else:
        result = asyncio.run(read_postgres_scoped_query(connection, admission, relation, scope))
        assert len(result.model_dump_json().encode("utf-8")) == MAX_RESULT_BYTES
        assert len(result.rows) == 32
        assert "A" * 32 not in repr(result)
