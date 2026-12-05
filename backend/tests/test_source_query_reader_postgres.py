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
    read_postgres_scoped_query,
)
from backend.tests.demo_database import DATABASE_URL, demo_database
from backend.tests.test_source_catalog_postgres import reader
from backend.tests.test_source_row_scope_postgres import prepare

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires disposable PostgreSQL17 with CREATEDB and CREATEROLE"
)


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
