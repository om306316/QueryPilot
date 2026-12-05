import asyncio
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Literal
from uuid import UUID

import psycopg
from psycopg import sql
from psycopg.pq import TransactionStatus
from psycopg.rows import TupleRow

from backend.app.connectors.postgres_catalog import (
    RelationName,
    SourceCatalogRejected,
    configure_postgres_reader,
    require_postgres_relation,
    validate_catalog_selection,
)

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}", re.ASCII)
_RELATION_SCOPE = """
SELECT c.relrowsecurity, c.relforcerowsecurity,
       pg_catalog.row_security_active(c.oid),
       a.atttypid = 'pg_catalog.uuid'::pg_catalog.regtype,
       a.attnotnull, pg_catalog.quote_ident(a.attname),
       role.oid::bigint, role.rolname
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
JOIN pg_catalog.pg_roles role ON role.rolname=current_user
WHERE c.oid=%s::oid AND a.attname=%s
"""
_POLICIES = """
SELECT p.polname, p.polcmd, p.polpermissive, p.polroles,
       pg_catalog.pg_get_expr(p.polqual,p.polrelid)
FROM pg_catalog.pg_policy p
WHERE p.polrelid=%s::oid AND p.polcmd IN ('r','*')
  AND (0::oid=ANY(p.polroles) OR %s::oid=ANY(p.polroles))
ORDER BY p.polname LIMIT 2
"""


class SourceRowScopeRejected(Exception):
    def __init__(self) -> None:
        super().__init__("Source row scope is unavailable or unsupported.")


class SourceRowScopeUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Source row scope inspection is unavailable.")


@dataclass(frozen=True)
class SourceRowScope:
    """Trusted operator selection, not a client-declared tenant mapping."""

    relation: RelationName
    reader_role: str
    policy_name: str
    tenant_column: str
    tenant_value: UUID = field(repr=False)

    def validate(self) -> None:
        validate_catalog_selection((self.relation,))
        if type(self.tenant_value) is not UUID or any(
            type(name) is not str or _IDENTIFIER.fullmatch(name) is None
            for name in (self.reader_role, self.policy_name, self.tenant_column)
        ):
            raise SourceRowScopeRejected()


@dataclass(frozen=True)
class SourceRowScopeObservation:
    relation_oid: int
    reader_role_oid: int
    status: Literal["requires_current_mapping_and_dispatch_gates"] = (
        "requires_current_mapping_and_dispatch_gates"
    )


def require_exact_uuid_policy(
    expression: object, quoted_column: str, expected_tenant: UUID
) -> None:
    expected = f"({quoted_column} = '{expected_tenant}'::uuid)"
    if type(expression) is not str or expression != expected:
        raise SourceRowScopeRejected()


@asynccontextmanager
async def postgres_row_scoped_transaction(
    connection: psycopg.AsyncConnection[TupleRow], scope: SourceRowScope
) -> AsyncIterator[SourceRowScopeObservation]:
    """Hold a verified fixed-UUID RLS policy during a bounded read-only transaction."""
    scope.validate()
    if connection.info.transaction_status != TransactionStatus.IDLE:
        raise SourceCatalogRejected("reader")
    if not 170000 <= connection.info.server_version < 180000:
        raise SourceCatalogRejected("server")
    try:
        async with asyncio.timeout(10), connection.transaction():
            await configure_postgres_reader(connection)
            await connection.execute("SET LOCAL row_security = on")
            await connection.execute(
                sql.SQL("LOCK TABLE {}.{} IN ACCESS SHARE MODE").format(
                    sql.Identifier(scope.relation.schema),
                    sql.Identifier(scope.relation.table),
                )
            )
            oid = await require_postgres_relation(connection, scope.relation)
            row = await (
                await connection.execute(_RELATION_SCOPE, (oid, scope.tenant_column))
            ).fetchone()
            if (
                row is None
                or len(row) != 8
                or any(value is not True for value in row[:5])
                or type(row[5]) is not str
                or type(row[6]) is not int
                or row[6] <= 0
                or row[7] != scope.reader_role
            ):
                raise SourceRowScopeRejected()
            policies = await (await connection.execute(_POLICIES, (oid, row[6]))).fetchall()
            if (
                len(policies) != 1
                or len(policies[0]) != 5
                or policies[0][0] != scope.policy_name
                or policies[0][1] != "r"
                or policies[0][2] is not True
                or policies[0][3] != [row[6]]
            ):
                raise SourceRowScopeRejected()
            require_exact_uuid_policy(policies[0][4], row[5], scope.tenant_value)
            yield SourceRowScopeObservation(oid, row[6])
    except (psycopg.Error, TimeoutError):
        raise SourceRowScopeUnavailable() from None
