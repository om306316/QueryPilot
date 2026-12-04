from dataclasses import astuple

import psycopg
from psycopg import sql
from psycopg.pq import TransactionStatus

from ai_engine.demo.commerce import (
    DEFAULT_SEED,
    FixtureManifest,
    fixture_json,
    generate_commerce,
    manifest_for,
)

_SCHEMA = """
CREATE SCHEMA commerce;
REVOKE ALL ON SCHEMA commerce FROM PUBLIC;
CREATE TABLE commerce.customers (
    customer_id bigint PRIMARY KEY CHECK (customer_id > 0),
    name text NOT NULL,
    email text NOT NULL UNIQUE CHECK (email LIKE '%@example.invalid'),
    region text NOT NULL,
    signup_date date NOT NULL,
    customer_segment text
);
CREATE TABLE commerce.products (
    product_id bigint PRIMARY KEY CHECK (product_id > 0),
    product_name text NOT NULL,
    category text NOT NULL,
    price numeric(18,2) NOT NULL CHECK (price >= 0),
    cost numeric(18,2) NOT NULL CHECK (cost >= 0)
);
CREATE TABLE commerce.orders (
    order_id bigint PRIMARY KEY CHECK (order_id > 0),
    customer_id bigint NOT NULL REFERENCES commerce.customers,
    order_date timestamptz NOT NULL,
    status text NOT NULL CHECK (status IN ('completed','canceled','payment_failed','pending')),
    region text NOT NULL
);
CREATE TABLE commerce.order_items (
    item_id bigint PRIMARY KEY CHECK (item_id > 0),
    order_id bigint NOT NULL REFERENCES commerce.orders,
    product_id bigint NOT NULL REFERENCES commerce.products,
    quantity integer NOT NULL CHECK (quantity > 0),
    unit_price numeric(18,2) NOT NULL CHECK (unit_price >= 0),
    discount numeric(7,6) NOT NULL CHECK (discount BETWEEN 0 AND 1)
);
CREATE TABLE commerce.payments (
    payment_id bigint PRIMARY KEY CHECK (payment_id > 0),
    order_id bigint NOT NULL REFERENCES commerce.orders,
    payment_date timestamptz NOT NULL,
    payment_status text NOT NULL
        CHECK (payment_status IN ('captured','refunded','failed','pending')),
    payment_method text NOT NULL,
    amount numeric(18,2) NOT NULL CHECK (amount >= 0),
    CHECK (payment_status <> 'refunded' OR amount > 0)
);
CREATE INDEX ON commerce.orders (customer_id);
CREATE INDEX ON commerce.orders (order_date);
CREATE INDEX ON commerce.order_items (order_id);
CREATE INDEX ON commerce.order_items (product_id);
CREATE INDEX ON commerce.payments (order_id);
CREATE INDEX ON commerce.payments (payment_date, payment_status);
CREATE TABLE commerce.seed_manifest (
    manifest_id integer PRIMARY KEY CHECK (manifest_id = 1),
    manifest jsonb NOT NULL
);
REVOKE ALL ON ALL TABLES IN SCHEMA commerce FROM PUBLIC;
"""

_HAS_USER_OBJECTS = """
SELECT
    EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace
        WHERE nspname !~ '^pg_' AND nspname NOT IN ('public','information_schema')
    )
    OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public'
    )
    OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'
    )
    OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_type t
        JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname = 'public'
    )
"""


class DemoInitializationDenied(ValueError):
    def __init__(self) -> None:
        super().__init__(
            "Demo initialization requires an idle connection to a fresh, empty "
            "querypilot_demo_* database. Existing objects are never replaced."
        )


def initialize_demo(
    connection: psycopg.Connection[tuple[object, ...]], *, seed: int = DEFAULT_SEED
) -> FixtureManifest:
    """Operator-only, atomic seed. Never called by the API, worker or connector."""
    if connection.info.transaction_status != TransactionStatus.IDLE:
        raise DemoInitializationDenied()
    fixture = generate_commerce(seed)
    manifest = manifest_for(fixture)
    with connection.transaction():
        connection.execute("SET LOCAL statement_timeout = '30s'")
        connection.execute("SET LOCAL lock_timeout = '5s'")
        connection.execute("SELECT pg_catalog.pg_advisory_xact_lock(711962887921)")
        name_row = connection.execute("SELECT pg_catalog.current_database()").fetchone()
        if (
            name_row is None
            or not isinstance(name_row[0], str)
            or not name_row[0].startswith("querypilot_demo_")
            or connection.execute(_HAS_USER_OBJECTS).fetchone() != (False,)
        ):
            raise DemoInitializationDenied()
        connection.execute(
            sql.SQL("REVOKE CREATE, TEMPORARY ON DATABASE {} FROM PUBLIC").format(
                sql.Identifier(name_row[0])
            )
        )
        connection.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        connection.execute(_SCHEMA)
        with connection.cursor() as cursor:
            cursor.executemany(
                "INSERT INTO commerce.customers VALUES (%s,%s,%s,%s,%s,%s)",
                [astuple(row) for row in fixture.customers],
            )
            cursor.executemany(
                "INSERT INTO commerce.products VALUES (%s,%s,%s,%s,%s,%s)",
                [astuple(row) for row in fixture.products],
            )
            cursor.executemany(
                "INSERT INTO commerce.orders VALUES (%s,%s,%s,%s,%s)",
                [astuple(row) for row in fixture.orders],
            )
            cursor.executemany(
                "INSERT INTO commerce.order_items VALUES (%s,%s,%s,%s,%s,%s,%s)",
                [astuple(row) for row in fixture.order_items],
            )
            cursor.executemany(
                "INSERT INTO commerce.payments VALUES (%s,%s,%s,%s,%s,%s)",
                [
                    (
                        row.payment_id,
                        row.order_id,
                        row.payment_date,
                        row.payment_status.value,
                        row.payment_method,
                        row.amount,
                    )
                    for row in fixture.payments
                ],
            )
        connection.execute(
            "INSERT INTO commerce.seed_manifest VALUES (1,%s::jsonb)", (fixture_json(manifest),)
        )
    return manifest
