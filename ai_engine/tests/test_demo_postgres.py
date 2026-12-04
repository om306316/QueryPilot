import json
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import astuple, replace
from decimal import Decimal
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.types.json import set_json_loads

from ai_engine.demo.commerce import CommerceFixture, fixture_json, generate_commerce, manifest_for
from ai_engine.demo.postgres import DemoInitializationDenied, initialize_demo
from ai_engine.sql.explain import (
    EstimateDisposition,
    EstimatePolicy,
    EstimateReason,
    assess_postgres_explain,
)
from backend.tests.demo_database import DATABASE_URL, demo_database
from backend.tests.demo_database import demo_dsn as _dsn
from infrastructure.scripts.seed_demo import main

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires disposable PostgreSQL with CREATEDB and CREATEROLE"
)


def test_plain_postgres_explain_wire_estimates_are_parsed_in_a_read_only_transaction() -> None:
    with demo_database() as connection:
        initialize_demo(connection)
        set_json_loads(
            lambda value: value.encode("utf-8") if isinstance(value, str) else value,
            context=connection,
        )
        with connection.transaction():
            connection.execute("SET TRANSACTION READ ONLY")
            row = connection.execute(
                "EXPLAIN (FORMAT JSON, COSTS TRUE) SELECT sum(amount) FROM commerce.payments "
                "WHERE payment_status = %s",
                ("captured",),
            ).fetchone()
        assert row is not None and isinstance(row[0], bytes)
        assessment = assess_postgres_explain(row[0])
        assert assessment.disposition == EstimateDisposition.WITHIN_ESTIMATE
        assert assessment.estimate.node_count >= 2
        assert assessment.estimate.max_node_rows > 0
        constrained = assess_postgres_explain(
            row[0],
            policy=EstimatePolicy(soft_total_cost=Decimal("0.01"), hard_total_cost=Decimal("0.02")),
        )
        assert constrained.disposition == EstimateDisposition.REJECTED
        assert EstimateReason.COST_HARD in constrained.reasons


def test_real_seed_rows_and_independent_sql_recognition_decomposition_and_fanout() -> None:
    with demo_database() as connection:
        manifest = initialize_demo(connection)
        fixture = generate_commerce()
        assert manifest == manifest_for(fixture)
        for name, rows in (
            ("customers", fixture.customers),
            ("products", fixture.products),
            ("orders", fixture.orders),
            ("order_items", fixture.order_items),
            ("payments", fixture.payments),
        ):
            actual = connection.execute(
                sql.SQL("SELECT * FROM commerce.{} ORDER BY 1").format(sql.Identifier(name))
            ).fetchall()
            assert actual == [astuple(row) for row in rows]
        assert connection.execute("SELECT manifest FROM commerce.seed_manifest").fetchone() == (
            json.loads(fixture_json(manifest)),
        )
        assert connection.execute("""
            SELECT date_trunc('month', payment_date AT TIME ZONE 'UTC')::date::text,
                   sum(amount) FILTER (WHERE payment_status = 'captured'),
                   sum(amount) FILTER (WHERE payment_status = 'refunded'),
                   sum(CASE payment_status WHEN 'captured' THEN amount
                                           WHEN 'refunded' THEN -amount ELSE 0 END),
                   count(DISTINCT order_id) FILTER (WHERE payment_status = 'captured')
            FROM commerce.payments
            WHERE payment_date >= '2026-02-01T00:00:00Z'::timestamptz
              AND payment_date <  '2026-04-01T00:00:00Z'::timestamptz
            GROUP BY 1 ORDER BY 1
        """).fetchall() == [
            ("2026-02-01", Decimal("10000"), Decimal("80"), Decimal("9920"), 100),
            ("2026-03-01", Decimal("8500"), Decimal("120"), Decimal("8380"), 85),
        ]
        assert connection.execute("""
            SELECT o.region,
                sum(p.amount) FILTER (WHERE p.payment_date < '2026-03-01T00:00:00Z'::timestamptz),
                sum(p.amount) FILTER (WHERE p.payment_date >= '2026-03-01T00:00:00Z'::timestamptz)
            FROM commerce.payments p JOIN commerce.orders o USING (order_id)
            WHERE p.payment_status = 'captured'
              AND p.payment_date >= '2026-02-01T00:00:00Z'::timestamptz
              AND p.payment_date < '2026-04-01T00:00:00Z'::timestamptz
            GROUP BY o.region ORDER BY o.region
        """).fetchall() == [
            ("Asia Pacific", Decimal("2500"), Decimal("2500")),
            ("Europe", Decimal("2500"), Decimal("2500")),
            ("Latin America", Decimal("2500"), Decimal("1000")),
            ("North America", Decimal("2500"), Decimal("2500")),
        ]
        assert connection.execute("""
            SELECT sum(p.amount)
            FROM commerce.payments p JOIN commerce.order_items i USING (order_id)
            WHERE p.payment_status = 'captured'
              AND p.payment_date >= '2026-03-01T00:00:00Z'::timestamptz
              AND p.payment_date < '2026-04-01T00:00:00Z'::timestamptz
        """).fetchone() != (Decimal("8500"),)
        assert connection.execute("""
            SELECT count(*) FROM (
                SELECT o.order_id
                FROM commerce.orders o JOIN commerce.order_items i USING (order_id)
                GROUP BY o.order_id
                HAVING sum(round(i.quantity * i.unit_price * (1-i.discount), 2)) NOT IN (0,100)
            ) invalid
        """).fetchone() == (0,)
        with pytest.raises(DemoInitializationDenied):
            initialize_demo(connection)
        assert connection.execute("SELECT count(*) FROM commerce.seed_manifest").fetchone() == (1,)


def test_seed_grants_nothing_to_public_and_supports_an_explicit_select_only_reader() -> None:
    role = "qp_demo_reader_" + uuid4().hex
    with demo_database() as connection:
        initialize_demo(connection)
        connection.execute(
            sql.SQL(
                "CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
            ).format(sql.Identifier(role))
        )
        try:
            connection.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                connection.execute("SELECT count(*) FROM commerce.payments")
            connection.execute("RESET ROLE")
            connection.execute(
                sql.SQL("GRANT USAGE ON SCHEMA commerce TO {}").format(sql.Identifier(role))
            )
            connection.execute(
                sql.SQL(
                    "GRANT SELECT ON commerce.customers, commerce.products, commerce.orders, "
                    "commerce.order_items, commerce.payments TO {}"
                ).format(sql.Identifier(role))
            )
            connection.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
            assert connection.execute("SELECT count(*) > 0 FROM commerce.payments").fetchone() == (
                True,
            )
            for statement in (
                "UPDATE commerce.payments SET amount = 0",
                "CREATE TABLE commerce.forbidden (id integer)",
                "CREATE TABLE public.forbidden (id integer)",
                "CREATE TEMP TABLE forbidden (id integer)",
                "SELECT manifest FROM commerce.seed_manifest",
            ):
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    connection.execute(statement)
        finally:
            connection.execute("RESET ROLE")
            connection.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
            connection.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


@pytest.mark.parametrize("reason", ["wrong-name", "occupied", "busy"])
def test_seed_refuses_wrong_target_existing_data_and_callers_active_transaction(
    reason: str,
) -> None:
    with demo_database(
        "unrelated_demo_" if reason == "wrong-name" else "querypilot_demo_"
    ) as connection:
        if reason == "occupied":
            connection.execute("CREATE TABLE public.preserve_me (id integer)")
            connection.execute("INSERT INTO public.preserve_me VALUES (42)")
        if reason == "busy":
            with connection.transaction():
                with pytest.raises(DemoInitializationDenied):
                    initialize_demo(connection)
                assert connection.execute("SELECT 42").fetchone() == (42,)
        else:
            with pytest.raises(DemoInitializationDenied):
                initialize_demo(connection)
        assert connection.execute("SELECT to_regnamespace('commerce')").fetchone() == (None,)
        if reason == "occupied":
            assert connection.execute("SELECT id FROM public.preserve_me").fetchall() == [(42,)]


def test_seed_failure_rolls_back_rows_schema_and_database_acl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = generate_commerce()
    broken = replace(
        fixture,
        order_items=(replace(fixture.order_items[0], product_id=999_999), *fixture.order_items[1:]),
    )

    def invalid_fixture(seed: int) -> CommerceFixture:
        return broken

    with demo_database() as connection:
        acl_query = "SELECT datacl FROM pg_catalog.pg_database WHERE datname=current_database()"
        before = connection.execute(acl_query).fetchone()
        with monkeypatch.context() as patch:
            patch.setattr("ai_engine.demo.postgres.generate_commerce", invalid_fixture)
            with pytest.raises(psycopg.errors.ForeignKeyViolation):
                initialize_demo(connection)
        assert connection.execute("SELECT to_regnamespace('commerce')").fetchone() == (None,)
        assert connection.execute(acl_query).fetchone() == before
        assert initialize_demo(connection) == manifest_for(fixture)


def test_concurrent_initialization_commits_one_fixture_without_partial_replacement() -> None:
    with demo_database() as connection:
        dsn = _dsn(connection.info.dbname)

        def initialize() -> str:
            with psycopg.connect(dsn, autocommit=True) as candidate:
                try:
                    initialize_demo(candidate)
                except DemoInitializationDenied:
                    return "denied"
                return "initialized"

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(initialize) for _ in range(2)]
            assert sorted(future.result(timeout=30) for future in futures) == [
                "denied",
                "initialized",
            ]
        assert connection.execute("SELECT count(*) FROM commerce.seed_manifest").fetchone() == (1,)


def test_real_operator_command_commits_the_requested_seed_and_emits_only_its_manifest(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    with demo_database() as connection:
        monkeypatch.setattr(sys, "argv", ["seed_demo", "--seed", "0"])
        monkeypatch.setenv("QUERYPILOT_ENVIRONMENT", "test")
        monkeypatch.setenv("QUERYPILOT_DEMO_DATABASE_URL", _dsn(connection.info.dbname))
        assert main() == 0
        output = capsys.readouterr()
        assert output.err == ""
        expected = json.loads(fixture_json(manifest_for(generate_commerce(0))))
        assert json.loads(output.out) == expected
        assert connection.execute("SELECT manifest FROM commerce.seed_manifest").fetchone() == (
            expected,
        )
