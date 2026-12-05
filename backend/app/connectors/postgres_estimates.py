import asyncio

import psycopg
from psycopg import sql
from psycopg.pq import TransactionStatus
from psycopg.rows import TupleRow
from psycopg.types.json import set_json_loads

from ai_engine.sql.admission import AuthorizedRelation, SQLAdmission, SQLRejected, admit_postgres
from ai_engine.sql.explain import (
    EstimatePolicy,
    ExplainAssessment,
    ExplainRejected,
    assess_postgres_explain,
)
from backend.app.connectors.postgres_catalog import (
    RelationName,
    SourceCatalogRejected,
    configure_postgres_reader,
    require_postgres_relation,
    validate_catalog_selection,
)


class SourceEstimateUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Source planner estimate is unavailable.")


def require_exact_admission(admission: SQLAdmission, relation: AuthorizedRelation) -> None:
    current = admit_postgres(
        admission.sql, relation, admission.bindings, max_rows=admission.row_limit
    )
    if current != admission:
        raise SQLRejected("changed_admission")


async def estimate_postgres_query(
    connection: psycopg.AsyncConnection[TupleRow],
    admission: SQLAdmission,
    relation: AuthorizedRelation,
    *,
    policy: EstimatePolicy | None = None,
) -> ExplainAssessment:
    """Internal plain EXPLAIN only; neither query permission nor isolation/approval proof."""
    require_exact_admission(admission, relation)
    name = RelationName(relation.schema, relation.table)
    validate_catalog_selection((name,))
    if connection.info.transaction_status != TransactionStatus.IDLE:
        raise SourceCatalogRejected("reader")
    if not 170000 <= connection.info.server_version < 180000:
        raise SourceCatalogRejected("server")
    try:
        async with asyncio.timeout(10), connection.transaction():
            await configure_postgres_reader(connection)
            await connection.execute(
                sql.SQL("LOCK TABLE {}.{} IN ACCESS SHARE MODE").format(
                    sql.Identifier(name.schema), sql.Identifier(name.table)
                )
            )
            await require_postgres_relation(connection, name)
            return await assess_admitted_statement(connection, admission, relation, policy=policy)
    except (psycopg.Error, TimeoutError):
        raise SourceEstimateUnavailable() from None


async def assess_admitted_statement(
    connection: psycopg.AsyncConnection[TupleRow],
    admission: SQLAdmission,
    relation: AuthorizedRelation,
    *,
    policy: EstimatePolicy | None = None,
) -> ExplainAssessment:
    """Internal plain EXPLAIN within an already established source transaction."""
    require_exact_admission(admission, relation)
    if connection.info.transaction_status != TransactionStatus.INTRANS:
        raise SourceCatalogRejected("reader")
    async with connection.cursor() as cursor:
        # Preserve the wire JSON for strict duplicate/numeric/budget validation.
        set_json_loads(lambda raw: raw, context=cursor)
        await cursor.execute(
            "EXPLAIN (FORMAT JSON, ANALYZE FALSE, VERBOSE FALSE, COSTS TRUE) " + admission.sql,
            {binding.name: binding.value for binding in admission.bindings},
        )
        rows = await cursor.fetchmany(2)
    if len(rows) != 1 or len(rows[0]) != 1 or type(rows[0][0]) is not bytes:
        raise ExplainRejected("invalid_document")
    return assess_postgres_explain(rows[0][0], policy=policy)
