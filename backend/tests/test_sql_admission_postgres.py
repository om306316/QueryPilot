import asyncio
from datetime import date
from decimal import Decimal
from uuid import uuid4

import psycopg
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.sql.admission import AuthorizedRelation, Binding, admit_postgres
from backend.tests.tenant_database import DATABASE_URL, database

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


def test_canonical_admitted_sql_executes_with_bound_values_under_read_only_postgres_role() -> None:
    async def run() -> None:
        assert DATABASE_URL is not None
        async with database() as fixture:
            schema = f"qp_sql_{uuid4().hex}"
            owners = async_sessionmaker(fixture.engine)
            async with owners.begin() as session:
                await session.execute(text(f'CREATE SCHEMA "{schema}"'))
                await session.execute(
                    text(
                        f'CREATE TABLE "{schema}".orders '
                        "(category text NOT NULL, amount numeric NOT NULL, "
                        "ordered_at date NOT NULL)"
                    )
                )
                await session.execute(
                    text(
                        f'INSERT INTO "{schema}".orders VALUES '
                        "('retail', 10, '2026-01-01'), ('retail', 20, '2026-01-02'), "
                        "('enterprise', 30, '2026-01-03')"
                    )
                )
                await session.execute(
                    text(f'GRANT USAGE ON SCHEMA "{schema}" TO {fixture.quoted_role}')
                )
                await session.execute(
                    text(f'GRANT SELECT ON "{schema}".orders TO {fixture.quoted_role}')
                )
            relation = AuthorizedRelation(
                uuid4(),
                schema,
                "orders",
                frozenset(
                    {
                        "category",
                        "amount",
                        "ordered_at",
                    }
                ),
            )
            result = admit_postgres(
                f"SELECT category, SUM(amount) AS total FROM {schema}.orders "
                "WHERE ordered_at >= :since GROUP BY category HAVING SUM(amount) > :minimum "
                "ORDER BY total DESC, category ASC",
                relation,
                (Binding("since", date(2026, 1, 1)), Binding("minimum", Decimal("20"))),
                max_rows=1,
            )
            try:
                connection = await psycopg.AsyncConnection.connect(
                    DATABASE_URL.replace("postgresql+asyncpg://", "postgresql://", 1),
                    options=f"-c role={fixture.role}",
                    autocommit=True,
                )
                async with connection:
                    async with connection.transaction():
                        await connection.execute("SET TRANSACTION READ ONLY")
                        await connection.execute("SET LOCAL statement_timeout = '2s'")
                        await connection.execute("SET LOCAL search_path = pg_catalog")
                        cursor = await connection.execute(
                            result.sql, {binding.name: binding.value for binding in result.bindings}
                        )
                        assert await cursor.fetchall() == [("enterprise", Decimal("30"))]
                    uppercase = admit_postgres(
                        f"SELECT AMOUNT FROM {schema.upper()}.ORDERS ORDER BY AMOUNT LIMIT 2",
                        relation,
                    )
                    async with connection.transaction():
                        await connection.execute("SET TRANSACTION READ ONLY")
                        cursor = await connection.execute(uppercase.sql)
                        assert await cursor.fetchall() == [(Decimal("10"),), (Decimal("20"),)]
                    # The engine restriction still denies a write even if a future parser fails.
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        await connection.execute(
                            f'INSERT INTO "{schema}".orders VALUES (NULL, 0, NULL)'
                        )
                    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
                        async with connection.transaction():
                            await connection.execute("SET TRANSACTION READ ONLY")
                            await connection.execute(f'DELETE FROM "{schema}".orders')
            finally:
                async with owners.begin() as session:
                    await session.execute(text(f'DROP TABLE "{schema}".orders'))
                    await session.execute(text(f'DROP SCHEMA "{schema}"'))

    asyncio.run(run())
