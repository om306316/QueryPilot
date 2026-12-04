import hashlib
from dataclasses import replace
from datetime import UTC, date, datetime
from decimal import Decimal
from uuid import uuid4

import pytest
import sqlglot
from sqlglot import exp

from ai_engine.sql.admission import (
    AuthorizedRelation,
    Binding,
    BoundValue,
    SQLRejected,
    admit_postgres,
)

RELATION = AuthorizedRelation(
    uuid4(), "analytics", "orders", frozenset({"category", "amount", "ordered_at"})
)


def test_grouped_query_authorization_caps_and_parameter_isolation() -> None:
    value = "'; DROP TABLE orders; -- synthetic"
    result = admit_postgres(
        "SELECT category, SUM(amount) AS total FROM analytics.orders "
        "WHERE category = :category GROUP BY category HAVING SUM(amount) > :minimum "
        "ORDER BY total DESC",
        RELATION,
        (Binding("minimum", Decimal("10.50")), Binding("category", value)),
        max_rows=75,
    )
    assert result.row_limit == 75
    assert result.resolved_columns == ("amount", "category")
    assert result.status == "requires_execution_gates"
    assert value not in result.sql and value not in repr(result)
    assert result.sql_sha256 == hashlib.sha256(result.sql.encode()).hexdigest()
    parsed = sqlglot.parse_one(result.sql, read="postgres")
    assert parsed.args["limit"].expression.this == "75"
    table = parsed.find(exp.Table)
    assert table is not None and table.sql(dialect="postgres") == '"analytics"."orders"'
    assert [binding.name for binding in result.bindings] == ["category", "minimum"]
    assert "%(category)s" in result.sql


@pytest.mark.parametrize(
    "query",
    [
        "SELECT amount FROM analytics.orders",
        "SELECT MIN(amount), MAX(amount), AVG(amount), COUNT(*) FROM analytics.orders",
        "SELECT o.category, SUM(o.amount) AS total FROM analytics.orders AS o "
        "GROUP BY o.category ORDER BY total",
        "SELECT amount FROM analytics.orders WHERE amount IS NOT NULL",
        "SELECT amount FROM analytics.orders WHERE NOT (amount IS NULL)",
        "SELECT AMOUNT FROM ANALYTICS.ORDERS ORDER BY AMOUNT",
        'SELECT "amount" FROM "analytics"."orders"',
        "SELECT amount FROM analytics.orders /* SELECT pg_sleep(1) */;",
    ],
)
def test_supported_single_table_queries_remain_unapproved_for_execution(query: str) -> None:
    result = admit_postgres(query, RELATION)
    assert result.row_limit == 1000
    assert result.status == "requires_execution_gates"
    assert "pg_sleep" not in result.sql


def test_unquoted_case_is_folded_before_quoting_and_binding_case_is_preserved() -> None:
    result = admit_postgres(
        "SELECT AMOUNT FROM ANALYTICS.ORDERS WHERE AMOUNT > %(Minimum)s",
        RELATION,
        (Binding("Minimum", 4),),
    )
    assert '"amount"' in result.sql and '"AMOUNT"' not in result.sql
    assert "%(Minimum)s" in result.sql


@pytest.mark.parametrize(
    "limit,cap,expected", [(5, 1000, 5), (5000, 1000, 1000), (50, 20, 20), (1, 1, 1)]
)
def test_limit_preserves_smaller_caps_and_clamps_larger_values(
    limit: int, cap: int, expected: int
) -> None:
    result = admit_postgres(
        f"SELECT amount FROM analytics.orders LIMIT {limit}", RELATION, max_rows=cap
    )
    assert result.row_limit == expected
    assert sqlglot.parse_one(result.sql, read="postgres").args["limit"].expression.this == str(
        expected
    )


@pytest.mark.parametrize(
    "query",
    [
        "",
        "-- no statement",
        "SELECT",
        "SELECT amount FROM",
        "SELECT amount FROM analytics.orders; SELECT amount FROM analytics.orders",
        "SELECT amount FROM analytics.orders; DROP TABLE analytics.orders",
        "DELETE FROM analytics.orders RETURNING amount",
        "UPDATE analytics.orders SET amount = 0 RETURNING amount",
        "COPY analytics.orders TO PROGRAM 'whoami'",
        "EXPLAIN SELECT amount FROM analytics.orders",
        "SET ROLE owner",
        "SELECT amount INTO stolen FROM analytics.orders",
        "SELECT amount FROM analytics.orders FOR UPDATE",
        "WITH changed AS (DELETE FROM analytics.orders RETURNING *) SELECT * FROM changed",
        "WITH x AS (SELECT amount FROM analytics.orders) SELECT amount FROM x",
        "SELECT amount FROM analytics.orders UNION ALL SELECT amount FROM analytics.orders",
        "SELECT (SELECT amount FROM analytics.orders) FROM analytics.orders",
        "SELECT amount FROM analytics.orders JOIN analytics.orders other USING (amount)",
        "SELECT amount FROM analytics.orders, analytics.orders other",
        "SELECT pg_sleep(amount) FROM analytics.orders",
        "SELECT pg_read_file(category) FROM analytics.orders",
        "SELECT pg_catalog.abs(amount) FROM analytics.orders",
        "SELECT evil_function(amount) FROM analytics.orders",
        "SELECT lower(category) FROM analytics.orders",
        "SELECT * FROM analytics.orders",
        "SELECT orders.* FROM analytics.orders",
        "SELECT COUNT(orders.*) FROM analytics.orders",
        "SELECT amount FROM pg_catalog.pg_authid",
        "SELECT amount FROM information_schema.columns",
        "SELECT amount FROM orders",
        "SELECT amount FROM other.orders",
        'SELECT amount FROM analytics."ORDERS"',
        "SELECT amount FROM analytics.orders TABLESAMPLE SYSTEM (1)",
        "SELECT amount FROM analytics.orders OFFSET 1",
        "SELECT amount FROM analytics.orders LIMIT ALL",
        "SELECT amount FROM analytics.orders LIMIT -1",
        "SELECT amount FROM analytics.orders LIMIT 0",
        "SELECT amount FROM analytics.orders FETCH FIRST 5 ROWS WITH TIES",
        "SELECT DISTINCT amount FROM analytics.orders",
        "SELECT COUNT(DISTINCT amount) FROM analytics.orders",
        "SELECT COUNT(amount, category) FROM analytics.orders",
        "SELECT category FROM analytics.orders GROUP BY ALL",
        "SELECT amount FROM analytics.orders GROUP BY GROUPING SETS ((amount), ())",
        "SELECT SUM(amount) OVER () FROM analytics.orders",
        "SELECT amount::text FROM analytics.orders",
        "SELECT amount COLLATE evil FROM analytics.orders",
        "SELECT amount OPERATOR(evil.=) amount FROM analytics.orders",
        "SELECT category FROM analytics.orders WHERE category = 'synthetic'",
        "SELECT 1 FROM analytics.orders",
        "SELECT amount FROM analytics.orders ORDER BY 1",
        "SELECT amount FROM analytics.orders LIMIT :limit",
    ],
)
def test_unknown_or_unsafe_syntax_fails_closed_without_sql_in_error(query: str) -> None:
    with pytest.raises(SQLRejected) as failure:
        admit_postgres(query, RELATION)
    assert "synthetic" not in str(failure.value)
    assert "pg_authid" not in str(failure.value)


@pytest.mark.parametrize(
    "query",
    [
        "SELECT hidden FROM analytics.orders",
        "SELECT amount FROM analytics.orders WHERE hidden IS NULL",
        "SELECT amount FROM analytics.orders ORDER BY hidden",
        "SELECT amount FROM analytics.orders GROUP BY hidden",
        "SELECT SUM(amount) FROM analytics.orders HAVING MAX(hidden) IS NULL",
        "SELECT other.amount FROM analytics.orders",
        "SELECT amount AS hidden FROM analytics.orders WHERE hidden IS NULL",
        "SELECT amount FROM analytics.orders WHERE amount > :hidden",
        "SELECT amount AS total, amount AS total FROM analytics.orders",
        "SELECT schema.orders.amount FROM analytics.orders",
    ],
)
def test_column_authorization_covers_non_projection_positions(query: str) -> None:
    with pytest.raises(SQLRejected):
        admit_postgres(query, RELATION)


@pytest.mark.parametrize(
    "bindings",
    [
        (),
        (Binding("other", 1),),
        (Binding("value", 1), Binding("value", 2)),
        (Binding("value", float("nan")),),
        (Binding("value", float("inf")),),
        (Binding("value", Decimal("NaN")),),
        (Binding("value", Decimal("1e1000")),),
        (Binding("value", 2**64),),
        (Binding("value", "\x00"),),
        (Binding("value", "x" * 4097),),
        (Binding("value", "\ud800"),),
        (Binding("value", datetime(2026, 1, 1)),),
        (Binding("value;injection", 1),),
    ],
)
def test_missing_extra_duplicate_or_unbounded_parameters_are_rejected(
    bindings: tuple[Binding, ...],
) -> None:
    with pytest.raises(SQLRejected):
        admit_postgres(
            "SELECT amount FROM analytics.orders WHERE amount = :value", RELATION, bindings
        )


@pytest.mark.parametrize(
    "value",
    [
        None,
        "synthetic",
        5,
        0.5,
        True,
        Decimal("10.25"),
        date(2026, 1, 1),
        datetime(2026, 1, 1, tzinfo=UTC),
    ],
)
def test_bound_scalar_types_are_not_concatenated_into_sql(value: BoundValue) -> None:
    result = admit_postgres(
        "SELECT amount FROM analytics.orders WHERE amount = :value",
        RELATION,
        (Binding("value", value),),
    )
    assert "%(value)s" in result.sql
    assert result.bindings[0].value == value


def test_query_identifier_and_nesting_budgets_are_enforced() -> None:
    for query in (
        "SELECT amount FROM analytics.orders" + " " * 8192,
        "SELECT " + ", ".join(["amount"] * 33) + " FROM analytics.orders",
        "SELECT " + "(" * 25 + "amount" + ")" * 25 + " FROM analytics.orders",
        "SELECT \ud800 FROM analytics.orders",
    ):
        with pytest.raises(SQLRejected):
            admit_postgres(query, RELATION)
    for relation in (
        replace(RELATION, schema="pg_catalog"),
        replace(RELATION, columns=frozenset()),
        replace(RELATION, table="name;DROP"),
        replace(RELATION, schema="information_schema"),
    ):
        with pytest.raises(SQLRejected):
            admit_postgres("SELECT amount FROM analytics.orders", relation)


@pytest.mark.parametrize("cap", [0, -1, 1001, True])
def test_invalid_operator_row_cap_is_not_silently_defaulted(cap: int) -> None:
    with pytest.raises(ValueError):
        admit_postgres("SELECT amount FROM analytics.orders", RELATION, max_rows=cap)


def test_unsupported_statement_fallback_does_not_log_raw_sql(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with pytest.raises(SQLRejected):
        admit_postgres("EXPLAIN SELECT 'synthetic-sensitive-input'", RELATION)
    assert "synthetic-sensitive-input" not in caplog.text
