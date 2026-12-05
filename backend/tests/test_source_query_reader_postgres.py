import asyncio
from decimal import Decimal
from uuid import uuid4

import psycopg
import pytest

from ai_engine.demo.postgres import initialize_demo
from ai_engine.sql.admission import AuthorizedRelation, admit_postgres
from ai_engine.sql.explain import EstimateDisposition, EstimatePolicy
from backend.app.connectors.postgres_query_reader import (
    SourceQueryEstimateRejected,
    SourceResultRejected,
    probe_postgres_scoped_statement,
    read_postgres_scoped_query,
)
from backend.tests.demo_database import DATABASE_URL, demo_database
from backend.tests.test_source_catalog_postgres import reader
from backend.tests.test_source_row_scope_postgres import prepare

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires disposable PostgreSQL17 with CREATEDB and CREATEROLE"
)


@pytest.mark.parametrize(
    "disposition",
    [EstimateDisposition.WITHIN_ESTIMATE, EstimateDisposition.REVIEW, EstimateDisposition.REJECTED],
)
def test_native_scoped_probe_preserves_cost_disposition_and_never_executes_select(
    monkeypatch, disposition
):
    with demo_database() as operator:
        initialize_demo(operator)
        with reader(operator) as (role, dsn):
            scope = prepare(operator, role, uuid4())
            relation = AuthorizedRelation(
                uuid4(), "commerce", "scoped_entries", frozenset({"value"})
            )
            admission = admit_postgres("SELECT value FROM commerce.scoped_entries", relation)
            policy = EstimatePolicy(
                soft_total_cost=(
                    Decimal("1000000")
                    if disposition == EstimateDisposition.WITHIN_ESTIMATE
                    else Decimal("0.000001")
                ),
                hard_total_cost=(
                    Decimal("0.000002")
                    if disposition == EstimateDisposition.REJECTED
                    else Decimal("1000000")
                ),
            )
            statements = []
            original = psycopg.AsyncCursor.execute

            async def capture(self, query, *args, **kwargs):
                statements.append(
                    query
                    if isinstance(query, str)
                    else query.decode("utf-8")
                    if isinstance(query, bytes)
                    else query.as_string(self.connection)
                )
                return await original(self, query, *args, **kwargs)

            monkeypatch.setattr(psycopg.AsyncCursor, "execute", capture)

            async def run():
                async with await psycopg.AsyncConnection.connect(
                    dsn, autocommit=True
                ) as connection:
                    assessed = await probe_postgres_scoped_statement(
                        connection, admission, relation, scope, policy=policy
                    )
                    assert assessed.disposition == disposition
                    assert admission.sql not in statements
                    explains = [
                        statement for statement in statements if statement.startswith("EXPLAIN")
                    ]
                    assert len(explains) == 1
                    assert "ANALYZE FALSE" in explains[0]
                    assert "ANALYZE TRUE" not in explains[0]
                    assert connection.info.transaction_status == psycopg.pq.TransactionStatus.IDLE

            asyncio.run(run())


def test_actual_server_cursor_returns_only_scoped_rows_and_exact_decimal_aggregates():
    with demo_database() as operator:
        initialize_demo(operator)
        with reader(operator) as (role, dsn):
            scope = prepare(operator, role, uuid4())
            relation = AuthorizedRelation(
                uuid4(), "commerce", "scoped_entries", frozenset({"value"})
            )
            admission = admit_postgres(
                "SELECT SUM(value) AS metric_value FROM commerce.scoped_entries", relation
            )

            async def run():
                async with await psycopg.AsyncConnection.connect(
                    dsn, autocommit=True
                ) as connection:
                    result = await read_postgres_scoped_query(
                        connection, admission, relation, scope
                    )
                    assert result.columns == ("metric_value",)
                    assert result.rows[0][0].binding().value == Decimal("10")
                    assert result.rows[0][0].kind == "decimal"
                    assert result.status == "requires_protected_result_persistence"
                    assert await (await connection.execute("SELECT 42")).fetchone() == (42,)

            asyncio.run(run())


@pytest.mark.parametrize("disposition", [EstimateDisposition.REVIEW, EstimateDisposition.REJECTED])
def test_native_query_estimates_never_promote_review_or_hard_rejection_to_execution(disposition):
    with demo_database() as operator:
        initialize_demo(operator)
        with reader(operator) as (role, dsn):
            scope = prepare(operator, role, uuid4())
            relation = AuthorizedRelation(
                uuid4(), "commerce", "scoped_entries", frozenset({"value"})
            )
            admission = admit_postgres("SELECT value FROM commerce.scoped_entries", relation)
            policy = EstimatePolicy(
                soft_total_cost=Decimal("0.000001"),
                hard_total_cost=(
                    Decimal("0.000002")
                    if disposition == EstimateDisposition.REJECTED
                    else Decimal("1000000")
                ),
            )

            async def run():
                async with await psycopg.AsyncConnection.connect(
                    dsn, autocommit=True
                ) as connection:
                    with pytest.raises(SourceQueryEstimateRejected) as error:
                        await read_postgres_scoped_query(
                            connection, admission, relation, scope, policy=policy
                        )
                    assert error.value.disposition == disposition
                    assert await (await connection.execute("SELECT 42")).fetchone() == (42,)

            asyncio.run(run())


@pytest.mark.parametrize("budget", ["cell", "result"])
def test_native_server_cursor_rejects_oversized_cells_or_complete_result_without_partial_output(
    budget,
):
    with demo_database() as operator:
        initialize_demo(operator)
        with reader(operator) as (role, dsn):
            tenant = uuid4()
            scope = prepare(operator, role, tenant)
            operator.execute(
                "ALTER TABLE commerce.scoped_entries ALTER COLUMN value TYPE text USING value::text"
            )
            operator.execute("DELETE FROM commerce.scoped_entries")
            operator.execute(
                "INSERT INTO commerce.scoped_entries SELECT %s,%s FROM generate_series(1,%s)",
                (tenant, "A" * (4097 if budget == "cell" else 4096), 1 if budget == "cell" else 40),
            )
            relation = AuthorizedRelation(
                uuid4(), "commerce", "scoped_entries", frozenset({"value"})
            )
            admission = admit_postgres("SELECT value FROM commerce.scoped_entries", relation)

            async def run():
                async with await psycopg.AsyncConnection.connect(
                    dsn, autocommit=True
                ) as connection:
                    with pytest.raises(SourceResultRejected):
                        await read_postgres_scoped_query(connection, admission, relation, scope)
                    assert await (await connection.execute("SELECT 42")).fetchone() == (42,)

            asyncio.run(run())
