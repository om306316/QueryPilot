from decimal import Decimal
from uuid import uuid4

import pytest

from ai_engine.sql.admission import AuthorizedRelation
from backend.app.services.metric_plans import compile_metric_month, selected_metric
from backend.tests.demo_database import DATABASE_URL, demo_database
from backend.tests.test_metric_plans import window
from backend.tests.test_semantic_metrics import catalog, definition

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires explicitly disposable PostgreSQL with CREATEDB"
)


def test_explicit_total_aggregates_all_regions_without_requiring_the_region_column() -> None:
    with demo_database() as connection:
        with connection.transaction():
            connection.execute("CREATE SCHEMA ledger")
            connection.execute("""
                CREATE TABLE ledger.entries (
                    id bigint PRIMARY KEY, event_time timestamptz NOT NULL,
                    amount numeric(18,2) NOT NULL, currency text NOT NULL,
                    status text NOT NULL, region text NOT NULL
                )
            """)
            connection.execute("""
                INSERT INTO ledger.entries VALUES
                (1,'2026-03-01T00:00:00Z',100,'USD','captured','North'),
                (2,'2026-03-10T00:00:00Z',50,'USD','captured','South'),
                (3,'2026-03-10T00:00:00Z',99,'EUR','captured','South'),
                (4,'2026-03-10T00:00:00Z',99,'USD','refunded','North')
            """)
        admitted = compile_metric_month(
            selected_metric(definition(), ()),
            window().months[1],
            AuthorizedRelation(
                uuid4(),
                "ledger",
                "entries",
                frozenset({"id", "event_time", "amount", "currency", "status"}),
            ),
        )
        with connection.transaction():
            connection.execute("SET TRANSACTION READ ONLY")
            rows = connection.execute(
                admitted.sql,
                {item.name: item.value for item in admitted.bindings},
            ).fetchall()
        assert rows == [(Decimal("150.00"),)]


def test_compiled_metric_currency_status_and_calendar_bounds_match_independent_postgres_rows() -> (
    None
):
    with demo_database() as connection:
        with connection.transaction():
            connection.execute("CREATE SCHEMA ledger")
            connection.execute("""
                CREATE TABLE ledger.entries (
                    id bigint PRIMARY KEY, event_time timestamptz NOT NULL,
                    amount numeric(18,2) NOT NULL, currency text NOT NULL,
                    status text NOT NULL, region text NOT NULL
                )
            """)
            connection.execute("""
                INSERT INTO ledger.entries VALUES
                (1,'2026-02-01T00:00:00Z',100,'USD','captured','North'),
                (2,'2026-02-28T00:00:00Z',500,'EUR','captured','North'),
                (3,'2026-03-01T00:00:00Z',80,'USD','captured','North'),
                (4,'2026-03-01T00:00:00Z',20,'USD','refunded','North'),
                (5,'2026-04-01T00:00:00Z',999,'USD','captured','North'),
                (6,'2026-01-31T23:59:59Z',50,'USD','captured','North')
            """)
        relation = AuthorizedRelation(
            uuid4(),
            "ledger",
            "entries",
            frozenset(column.name for column in catalog().relations[0].columns),
        )
        sums = []
        counts = []
        for month in window().months:
            admitted = compile_metric_month(definition(), month, relation)
            count = compile_metric_month(
                definition(
                    formula={"operator": "count_rows"},
                    dimensions=[],
                    description="Count captured events across all currencies.",
                ),
                month,
                relation,
            )
            with connection.transaction():
                connection.execute("SET TRANSACTION READ ONLY")
                sums.append(
                    connection.execute(
                        admitted.sql,
                        {item.name: item.value for item in admitted.bindings},
                    ).fetchall()
                )
                counts.append(
                    connection.execute(
                        count.sql,
                        {item.name: item.value for item in count.bindings},
                    ).fetchall()
                )
        assert sums == [[("North", Decimal("100.00"))], [("North", Decimal("80.00"))]]
        assert counts == [[(2,)], [(1,)]]
        injected = compile_metric_month(
            definition(filters=[{"column": "status", "equals": "' OR 1=1--"}]),
            window().months[1],
            relation,
        )
        with connection.transaction():
            connection.execute("SET TRANSACTION READ ONLY")
            assert (
                connection.execute(
                    injected.sql,
                    {item.name: item.value for item in injected.bindings},
                ).fetchall()
                == []
            )
