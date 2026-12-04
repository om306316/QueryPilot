import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from ai_engine.demo.postgres import initialize_demo
from backend.app.connectors.postgres_catalog import (
    RelationName,
    SourceCatalogRejected,
    discover_postgres_catalog,
)
from backend.tests.demo_database import DATABASE_URL, demo_database, demo_dsn

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires disposable PostgreSQL 17 with CREATEDB and CREATEROLE"
)

_TABLES = ("customers", "products", "orders", "order_items", "payments")
_PASSWORD = "catalog-ci-only-password"


@contextmanager
def reader(operator: psycopg.Connection[tuple[object, ...]]) -> Iterator[tuple[str, str]]:
    role = "qp_catalog_" + uuid4().hex
    operator.execute(
        sql.SQL(
            "CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOINHERIT NOBYPASSRLS NOREPLICATION"
        ).format(sql.Identifier(role), sql.Literal(_PASSWORD))
    )
    try:
        operator.execute(
            sql.SQL("GRANT USAGE ON SCHEMA commerce TO {}").format(sql.Identifier(role))
        )
        operator.execute(
            sql.SQL(
                "GRANT SELECT ON commerce.customers,commerce.products,commerce.orders,"
                "commerce.order_items,commerce.payments TO {}"
            ).format(sql.Identifier(role))
        )
        yield role, make_conninfo(demo_dsn(operator.info.dbname), user=role, password=_PASSWORD)
    finally:
        operator.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
        operator.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


def test_real_reader_discovers_seed_columns_keys_and_only_selected_relationships() -> None:
    with demo_database() as operator:
        initialize_demo(operator)
        operator.execute("COMMENT ON TABLE commerce.orders IS 'must-not-be-ingested'")
        with reader(operator) as (_, dsn):

            async def run() -> None:
                async with await psycopg.AsyncConnection.connect(
                    dsn, autocommit=True
                ) as connection:
                    actual = await discover_postgres_catalog(
                        connection, tuple(RelationName("commerce", table) for table in _TABLES)
                    )
                    assert [item.name.table for item in actual.relations] == sorted(_TABLES)
                    assert sum(len(item.columns) for item in actual.relations) == 28
                    orders = next(item for item in actual.relations if item.name.table == "orders")
                    assert orders.primary_key == ("order_id",)
                    assert [
                        (column.name, column.type_name, column.nullable)
                        for column in orders.columns
                    ] == [
                        ("order_id", "bigint", False),
                        ("customer_id", "bigint", False),
                        ("order_date", "timestamp with time zone", False),
                        ("status", "text", False),
                        ("region", "text", False),
                    ]
                    customers = next(
                        item for item in actual.relations if item.name.table == "customers"
                    )
                    assert [column.name for column in customers.columns if column.nullable] == [
                        "customer_segment"
                    ]
                    assert len(actual.foreign_keys) == 4
                    assert {
                        (key.source.table, key.source_columns, key.target.table, key.target_columns)
                        for key in actual.foreign_keys
                    } == {
                        ("orders", ("customer_id",), "customers", ("customer_id",)),
                        ("order_items", ("order_id",), "orders", ("order_id",)),
                        ("order_items", ("product_id",), "products", ("product_id",)),
                        ("payments", ("order_id",), "orders", ("order_id",)),
                    }
                    assert all(key.validated for key in actual.foreign_keys)
                    assert "must-not-be-ingested" not in repr(actual)
                    isolated = await discover_postgres_catalog(
                        connection, (RelationName("commerce", "orders"),)
                    )
                    assert isolated.foreign_keys == ()
                    assert await (await connection.execute("SELECT 42")).fetchone() == (42,)

            asyncio.run(run())


def test_real_composite_keys_keep_constraint_order_and_dropped_attribute_gaps() -> None:
    with demo_database() as operator:
        initialize_demo(operator)
        operator.execute("""
            CREATE TABLE commerce.parent (obsolete integer, a bigint, b bigint, PRIMARY KEY (a,b));
            ALTER TABLE commerce.parent DROP COLUMN obsolete;
            CREATE TABLE commerce.child (ref_b bigint,ref_a bigint);
            ALTER TABLE commerce.child ADD CONSTRAINT reversed_fk
              FOREIGN KEY(ref_a,ref_b) REFERENCES commerce.parent(a,b) NOT VALID;
        """)
        with reader(operator) as (role, dsn):
            operator.execute(
                sql.SQL("GRANT SELECT ON commerce.parent,commerce.child TO {}").format(
                    sql.Identifier(role)
                )
            )

            async def run() -> None:
                async with await psycopg.AsyncConnection.connect(
                    dsn, autocommit=True
                ) as connection:
                    actual = await discover_postgres_catalog(
                        connection,
                        (RelationName("commerce", "parent"), RelationName("commerce", "child")),
                    )
                    assert actual.relations[1].primary_key == ("a", "b")
                    assert len(actual.foreign_keys) == 1
                    key = actual.foreign_keys[0]
                    assert key.source_columns == ("ref_a", "ref_b")
                    assert key.target_columns == ("a", "b")
                    assert key.validated is False

            asyncio.run(run())


@pytest.mark.parametrize(
    "reason", ["owner", "set-role", "write", "maintain", "ungranted", "view", "inheritance", "wide"]
)
def test_real_discovery_denies_unsafe_identity_permissions_and_relation_kinds(reason: str) -> None:
    with demo_database() as operator:
        initialize_demo(operator)
        with reader(operator) as (role, dsn):
            table = "orders"
            if reason in ("write", "maintain"):
                operator.execute(
                    sql.SQL("GRANT {} ON commerce.orders TO {}").format(
                        sql.SQL("UPDATE" if reason == "write" else "MAINTAIN"), sql.Identifier(role)
                    )
                )
            if reason == "ungranted":
                operator.execute(
                    sql.SQL("REVOKE SELECT ON commerce.orders FROM {}").format(sql.Identifier(role))
                )
            if reason == "view":
                operator.execute(
                    "CREATE VIEW commerce.orders_view AS SELECT * FROM commerce.orders"
                )
                operator.execute(
                    sql.SQL("GRANT SELECT ON commerce.orders_view TO {}").format(
                        sql.Identifier(role)
                    )
                )
                table = "orders_view"
            if reason == "inheritance":
                operator.execute("CREATE TABLE commerce.orders_child () INHERITS (commerce.orders)")
            if reason == "wide":
                operator.execute(
                    sql.SQL("CREATE TABLE commerce.wide ({})").format(
                        sql.SQL(",").join(
                            sql.SQL("{} bigint").format(sql.Identifier(f"c_{number}"))
                            for number in range(513)
                        )
                    )
                )
                operator.execute(
                    sql.SQL("GRANT SELECT ON commerce.wide TO {}").format(sql.Identifier(role))
                )
                table = "wide"
            if reason in ("owner", "set-role"):
                dsn = demo_dsn(operator.info.dbname)

            async def run() -> None:
                async with await psycopg.AsyncConnection.connect(
                    dsn, autocommit=True
                ) as connection:
                    if reason == "set-role":
                        await connection.execute(
                            sql.SQL("SET ROLE {}").format(sql.Identifier(role))
                        )
                    with pytest.raises(SourceCatalogRejected):
                        await discover_postgres_catalog(
                            connection, (RelationName("commerce", table),)
                        )
                    assert await (await connection.execute("SELECT 42")).fetchone() == (42,)

            asyncio.run(run())
