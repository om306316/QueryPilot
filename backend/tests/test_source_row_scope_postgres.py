import asyncio
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql

from ai_engine.demo.postgres import initialize_demo
from backend.app.connectors.postgres_catalog import RelationName
from backend.app.connectors.postgres_row_scope import (
    SourceRowScope,
    SourceRowScopeRejected,
    postgres_row_scoped_transaction,
)
from backend.tests.demo_database import DATABASE_URL, demo_database
from backend.tests.test_source_catalog_postgres import reader

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires disposable PostgreSQL17 with CREATEDB and CREATEROLE"
)


def prepare(operator, role, tenant):
    operator.execute(
        "CREATE TABLE commerce.scoped_entries(tenant_id uuid NOT NULL,value bigint NOT NULL)"
    )
    operator.execute("INSERT INTO commerce.scoped_entries VALUES(%s,10),(%s,99)", (tenant, uuid4()))
    operator.execute(
        sql.SQL("GRANT SELECT ON commerce.scoped_entries TO {}").format(sql.Identifier(role))
    )
    operator.execute("ALTER TABLE commerce.scoped_entries ENABLE ROW LEVEL SECURITY")
    operator.execute("ALTER TABLE commerce.scoped_entries FORCE ROW LEVEL SECURITY")
    operator.execute(
        sql.SQL(
            "CREATE POLICY tenant_scope ON commerce.scoped_entries FOR SELECT TO {} "
            "USING(tenant_id={}::uuid)"
        ).format(sql.Identifier(role), sql.Literal(str(tenant)))
    )
    return SourceRowScope(
        RelationName("commerce", "scoped_entries"), role, "tenant_scope", "tenant_id", tenant
    )


def test_actual_forced_rls_scope_filters_other_tenants_without_an_application_where_clause():
    with demo_database() as operator:
        initialize_demo(operator)
        with reader(operator) as (role, dsn):
            selection = prepare(operator, role, uuid4())

            async def run():
                async with await psycopg.AsyncConnection.connect(
                    dsn, autocommit=True
                ) as connection:
                    async with postgres_row_scoped_transaction(connection, selection) as observed:
                        assert observed.status == "requires_current_mapping_and_dispatch_gates"
                        assert await (
                            await connection.execute("SELECT value FROM commerce.scoped_entries")
                        ).fetchall() == [(10,)]
                        assert await (
                            await connection.execute("SHOW transaction_read_only")
                        ).fetchone() == ("on",)
                        with pytest.raises(
                            (
                                psycopg.errors.ReadOnlySqlTransaction,
                                psycopg.errors.InsufficientPrivilege,
                            )
                        ):
                            async with connection.transaction():
                                await connection.execute(
                                    "INSERT INTO commerce.scoped_entries VALUES "
                                    "(gen_random_uuid(),100)"
                                )
                    assert await (await connection.execute("SELECT 42")).fetchone() == (42,)

            asyncio.run(run())


@pytest.mark.parametrize(
    "change", ["disabled", "unforced", "public", "broad", "other_tenant", "session", "other_role"]
)
def test_actual_source_policies_cannot_bypass_the_selected_fixed_tenant_scope(change):
    with demo_database() as operator:
        initialize_demo(operator)
        with reader(operator) as (role, dsn):
            tenant = uuid4()
            selection = prepare(operator, role, tenant)
            if change == "disabled":
                operator.execute("ALTER TABLE commerce.scoped_entries DISABLE ROW LEVEL SECURITY")
            if change == "unforced":
                operator.execute("ALTER TABLE commerce.scoped_entries NO FORCE ROW LEVEL SECURITY")
            if change == "public":
                operator.execute(
                    "CREATE POLICY broad_public ON commerce.scoped_entries FOR SELECT "
                    "TO PUBLIC USING(true)"
                )
            if change in ("broad", "other_tenant", "session"):
                expression = {
                    "broad": sql.SQL("true"),
                    "other_tenant": sql.SQL("tenant_id={}::uuid").format(sql.Literal(str(uuid4()))),
                    "session": sql.SQL("tenant_id=current_setting('querypilot.tenant')::uuid"),
                }[change]
                operator.execute(
                    sql.SQL(
                        "ALTER POLICY tenant_scope ON commerce.scoped_entries USING({})"
                    ).format(expression)
                )
            if change == "other_role":
                selection = SourceRowScope(
                    selection.relation,
                    "different_reader",
                    selection.policy_name,
                    selection.tenant_column,
                    selection.tenant_value,
                )

            async def run():
                async with await psycopg.AsyncConnection.connect(
                    dsn, autocommit=True
                ) as connection:
                    with pytest.raises(SourceRowScopeRejected):
                        async with postgres_row_scoped_transaction(connection, selection):
                            pytest.fail("Unverified tenant scope must not reach caller SQL")
                    assert await (await connection.execute("SELECT 42")).fetchone() == (42,)

            asyncio.run(run())
