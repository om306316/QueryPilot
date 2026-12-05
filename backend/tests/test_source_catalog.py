import asyncio
from collections.abc import Sequence
from unittest.mock import AsyncMock, MagicMock

import psycopg
import pytest
from psycopg.pq import TransactionStatus

from backend.app.connectors.postgres_catalog import (
    RelationName,
    SourceCatalogRejected,
    SourceCatalogUnavailable,
    discover_postgres_catalog,
)


def connection() -> MagicMock:
    result = MagicMock(spec=psycopg.AsyncConnection)
    result.info.transaction_status = TransactionStatus.IDLE
    result.info.server_version = 170009
    result.execute = AsyncMock()

    def enter():
        result.info.transaction_status = TransactionStatus.INTRANS

    def exit_transaction(*_):
        result.info.transaction_status = TransactionStatus.IDLE
        return False

    result.transaction.return_value.__aenter__.side_effect = enter
    result.transaction.return_value.__aexit__.side_effect = exit_transaction
    return result


def cursor(
    *, row: tuple[object, ...] | None = None, rows: Sequence[tuple[object, ...]] = ()
) -> MagicMock:
    result = MagicMock()
    result.fetchone = AsyncMock(return_value=row)
    result.fetchall = AsyncMock(return_value=list(rows))
    return result


@pytest.mark.parametrize(
    "selection",
    [
        (),
        (RelationName("commerce", "orders"),) * 2,
        tuple(RelationName("commerce", f"t_{number}") for number in range(33)),
        (RelationName("pg_catalog", "pg_class"),),
        (RelationName("information_schema", "tables"),),
        (RelationName("commerce", "orders;select"),),
        (RelationName("commerce", "x" * 64),),
        (RelationName("commerce", "\u00e9"),),
        (RelationName(None, "orders"),),
        [RelationName("commerce", "orders")],
    ],
)
def test_invalid_or_unbounded_selection_never_starts_database_work(selection) -> None:
    client = connection()
    with pytest.raises(SourceCatalogRejected, match="selection"):
        asyncio.run(discover_postgres_catalog(client, selection))
    client.execute.assert_not_called()
    client.transaction.assert_not_called()


def test_busy_connection_and_unsupported_server_are_rejected_without_changing_caller_state() -> (
    None
):
    client = connection()
    client.info.transaction_status = TransactionStatus.INTRANS
    with pytest.raises(SourceCatalogRejected, match="reader"):
        asyncio.run(discover_postgres_catalog(client, (RelationName("commerce", "orders"),)))
    client.info.transaction_status = TransactionStatus.IDLE
    for version in (160000, 180000):
        client.info.server_version = version
        with pytest.raises(SourceCatalogRejected, match="server"):
            asyncio.run(discover_postgres_catalog(client, (RelationName("commerce", "orders"),)))
    client.execute.assert_not_called()


def test_driver_failures_are_sanitized_and_cancellation_is_not_swallowed() -> None:
    client = connection()
    client.execute.side_effect = psycopg.OperationalError("must-not-be-echoed")
    with pytest.raises(SourceCatalogUnavailable) as error:
        asyncio.run(discover_postgres_catalog(client, (RelationName("commerce", "orders"),)))
    assert str(error.value) == "Source catalog is unavailable."
    client.execute.side_effect = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(discover_postgres_catalog(client, (RelationName("commerce", "orders"),)))


@pytest.mark.parametrize(
    ("columns", "rule"),
    [
        ([], "bound"),
        ([(number, f"c_{number}", "bigint", True) for number in range(1, 514)], "bound"),
        ([(1, "id", "bigint", False), (2, "id", "text", True)], "metadata"),
        ([(True, "id", "bigint", False)], "metadata"),
        ([(1, "id", "x" * 257, False)], "metadata"),
        ([(1, "invalid-name", "bigint", False)], "metadata"),
        ([(1, "id", "bigint", None)], "metadata"),
    ],
)
def test_unsupported_or_oversized_column_metadata_never_returns_a_partial_catalog(
    columns, rule
) -> None:
    client = connection()
    client.execute.side_effect = [
        *([None] * 5),
        cursor(row=(True,)),
        cursor(row=(42,)),
        cursor(rows=columns),
    ]
    with pytest.raises(SourceCatalogRejected, match=rule):
        asyncio.run(discover_postgres_catalog(client, (RelationName("commerce", "orders"),)))


def test_metadata_is_bound_as_values_and_contains_no_sample_row_or_comment_query() -> None:
    client = connection()
    client.execute.side_effect = [
        *([None] * 5),
        cursor(row=(True,)),
        cursor(row=(42,)),
        cursor(rows=[(1, "id", "bigint", False)]),
        cursor(rows=[([1],)]),
        cursor(),
    ]
    actual = asyncio.run(
        discover_postgres_catalog(client, (RelationName("commerce", "SensitiveTable"),))
    )
    assert actual.relations[0].primary_key == ("id",)
    statements = "\n".join(call.args[0] for call in client.execute.call_args_list)
    assert "SensitiveTable" not in statements and "commerce" not in statements
    assert "pg_stats" not in statements and "description" not in statements
    assert "REPEATABLE READ READ ONLY" in statements
    assert ("commerce", "SensitiveTable") in [
        call.args[1] for call in client.execute.call_args_list if len(call.args) > 1
    ]


@pytest.mark.parametrize("positions", [None, [], [True], [999], [1, 1], ["1"]])
def test_invalid_key_positions_are_not_inferred_or_silently_removed(positions) -> None:
    client = connection()
    client.execute.side_effect = [
        *([None] * 5),
        cursor(row=(True,)),
        cursor(row=(42,)),
        cursor(rows=[(1, "id", "bigint", False)]),
        cursor(rows=[(positions,)]),
    ]
    with pytest.raises(SourceCatalogRejected, match="metadata"):
        asyncio.run(discover_postgres_catalog(client, (RelationName("commerce", "orders"),)))


def test_global_column_budget_cannot_be_bypassed_by_many_individually_bounded_tables() -> None:
    client = connection()
    responses = [*([None] * 5), cursor(row=(True,))]
    for oid in range(1, 6):
        responses.extend(
            [
                cursor(row=(oid,)),
                cursor(rows=[(number, f"c_{number}", "bigint", True) for number in range(1, 513)]),
            ]
        )
        if oid < 5:
            responses.append(cursor())
    client.execute.side_effect = responses
    with pytest.raises(SourceCatalogRejected, match="bound"):
        asyncio.run(
            discover_postgres_catalog(
                client, tuple(RelationName("commerce", f"t_{number}") for number in range(5))
            )
        )


def test_foreign_key_inventory_is_never_silently_truncated() -> None:
    client = connection()
    client.execute.side_effect = [
        *([None] * 5),
        cursor(row=(True,)),
        cursor(row=(42,)),
        cursor(rows=[(1, "id", "bigint", False)]),
        cursor(),
        cursor(rows=[()] * 129),
    ]
    with pytest.raises(SourceCatalogRejected, match="bound"):
        asyncio.run(discover_postgres_catalog(client, (RelationName("commerce", "orders"),)))


@pytest.mark.parametrize(
    ("table_count", "column_count", "key_count"),
    [(1, 512, 0), (4, 512, 0), (32, 1, 0), (1, 1, 128)],
)
def test_exact_supported_inventory_bounds_return_complete_metadata(
    table_count: int, column_count: int, key_count: int
) -> None:
    client = connection()
    responses = [*([None] * 5), cursor(row=(True,))]
    for oid in range(1, table_count + 1):
        responses.extend(
            [
                cursor(row=(oid,)),
                cursor(
                    rows=[
                        (number, f"c_{number}", "bigint", True)
                        for number in range(1, column_count + 1)
                    ]
                ),
                cursor(),
            ]
        )
    responses.append(
        cursor(rows=[(f"fk_{number}", 1, 1, [1], [1], True) for number in range(key_count)])
    )
    client.execute.side_effect = responses
    actual = asyncio.run(
        discover_postgres_catalog(
            client, tuple(RelationName("commerce", f"t_{number}") for number in range(table_count))
        )
    )
    assert len(actual.relations) == table_count
    assert sum(len(table.columns) for table in actual.relations) == table_count * column_count
    assert len(actual.foreign_keys) == key_count
