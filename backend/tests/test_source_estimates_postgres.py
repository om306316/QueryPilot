import asyncio
from decimal import Decimal
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql

from ai_engine.demo.postgres import initialize_demo
from ai_engine.sql.admission import AuthorizedRelation, Binding, admit_postgres
from ai_engine.sql.explain import EstimateDisposition, EstimatePolicy
from backend.app.connectors.postgres_catalog import SourceCatalogRejected
from backend.app.connectors.postgres_estimates import estimate_postgres_query
from backend.tests.demo_database import DATABASE_URL, demo_database, demo_dsn
from backend.tests.test_source_catalog_postgres import reader

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires disposable PostgreSQL 17 with CREATEDB and CREATEROLE"
)


@pytest.mark.parametrize(
    "disposition",
    [
        EstimateDisposition.WITHIN_ESTIMATE,
        EstimateDisposition.REVIEW,
        EstimateDisposition.REJECTED,
    ],
)
def test_actual_plain_explain_keeps_estimate_thresholds_separate_from_execution(disposition):
    with demo_database() as operator:
        initialize_demo(operator)
        with reader(operator) as (_, dsn):
            relation = AuthorizedRelation(uuid4(), "commerce", "orders", frozenset({"region"}))
            admission = admit_postgres(
                "SELECT COUNT(*) FROM commerce.orders WHERE region=%(region)s",
                relation,
                (Binding("region", "' OR 1=1--"),),
            )
            policy = EstimatePolicy(
                soft_total_cost=(
                    Decimal("0.000001")
                    if disposition != EstimateDisposition.WITHIN_ESTIMATE
                    else Decimal("1000000000")
                ),
                hard_total_cost=(
                    Decimal("0.000002")
                    if disposition == EstimateDisposition.REJECTED
                    else Decimal("1000000000")
                ),
                soft_node_rows=1000000000,
                hard_node_rows=1000000000,
                soft_row_volume_bytes=1000000000,
                hard_row_volume_bytes=1000000000,
            )

            async def run():
                async with await psycopg.AsyncConnection.connect(
                    dsn, autocommit=True
                ) as connection:
                    result = await estimate_postgres_query(
                        connection, admission, relation, policy=policy
                    )
                    assert result.disposition == disposition
                    assert result.estimate.total_cost > 0
                    assert len(result.explain_sha256) == 64
                    assert "' OR 1=1--" not in repr(result)
                    assert await (await connection.execute("SELECT 42")).fetchone() == (42,)

            asyncio.run(run())


@pytest.mark.parametrize("reason", ["write", "column_write", "owner", "active_transaction"])
def test_native_estimate_rejects_unsafe_source_identity_or_transaction(reason):
    with demo_database() as operator:
        initialize_demo(operator)
        with reader(operator) as (role, dsn):
            if reason in ("write", "column_write"):
                operator.execute(
                    sql.SQL("GRANT {} ON commerce.orders TO {}").format(
                        sql.SQL("UPDATE(region)" if reason == "column_write" else "UPDATE"),
                        sql.Identifier(role),
                    )
                )
            relation = AuthorizedRelation(uuid4(), "commerce", "orders", frozenset({"region"}))
            admission = admit_postgres("SELECT COUNT(*) FROM commerce.orders", relation)

            async def run():
                async with await psycopg.AsyncConnection.connect(
                    demo_dsn(operator.info.dbname) if reason == "owner" else dsn, autocommit=True
                ) as connection:
                    if reason == "active_transaction":
                        await connection.execute("BEGIN")
                    with pytest.raises(SourceCatalogRejected):
                        await estimate_postgres_query(connection, admission, relation)
                    if reason == "active_transaction":
                        await connection.execute("ROLLBACK")
                    assert await (await connection.execute("SELECT 42")).fetchone() == (42,)

            asyncio.run(run())
