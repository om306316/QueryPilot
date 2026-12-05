import asyncio
import re
from dataclasses import dataclass
from typing import Literal

import psycopg
from psycopg.pq import TransactionStatus
from psycopg.rows import TupleRow

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}", re.ASCII)
MAX_RELATIONS = 32
MAX_COLUMNS_PER_RELATION = 512
MAX_TOTAL_COLUMNS = 2048
MAX_FOREIGN_KEYS = 128
MAX_TYPE_NAME_LENGTH = 256


class SourceCatalogRejected(Exception):
    def __init__(
        self, rule: Literal["selection", "reader", "server", "relation", "metadata", "bound"]
    ) -> None:
        self.rule = rule
        super().__init__(f"Source catalog rejected: {rule}.")


class SourceCatalogUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Source catalog is unavailable.")


@dataclass(frozen=True, order=True)
class RelationName:
    schema: str
    table: str


@dataclass(frozen=True)
class DiscoveredColumn:
    name: str
    type_name: str
    nullable: bool


@dataclass(frozen=True)
class DiscoveredRelation:
    name: RelationName
    columns: tuple[DiscoveredColumn, ...]
    primary_key: tuple[str, ...]


@dataclass(frozen=True)
class DiscoveredForeignKey:
    name: str
    source: RelationName
    source_columns: tuple[str, ...]
    target: RelationName
    target_columns: tuple[str, ...]
    validated: bool


@dataclass(frozen=True)
class DiscoveredCatalog:
    """Untrusted metadata, not a persisted/versioned or grant-filtered SQL catalog."""

    relations: tuple[DiscoveredRelation, ...]
    foreign_keys: tuple[DiscoveredForeignKey, ...]


_READER = """
SELECT current_user = session_user
   AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles r
       WHERE r.rolname = current_user
         AND (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
   )
   AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles r
       WHERE r.rolname <> current_user AND pg_catalog.pg_has_role(current_user,r.oid,'MEMBER')
   )
   AND NOT pg_catalog.has_database_privilege(current_user,current_database(),'CREATE')
   AND NOT pg_catalog.has_database_privilege(current_user,current_database(),'TEMPORARY')
"""
_RELATION = """
SELECT c.oid::bigint
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname=%s AND c.relname=%s AND c.relkind='r'
  AND NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid
  )
  AND pg_catalog.has_schema_privilege(current_user,n.oid,'USAGE')
  AND pg_catalog.has_table_privilege(current_user,c.oid,'SELECT')
  AND NOT pg_catalog.has_table_privilege(
      current_user,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'
  )
  AND NOT pg_catalog.has_any_column_privilege(current_user,c.oid,'INSERT,UPDATE,REFERENCES')
  AND NOT pg_catalog.pg_has_role(current_user,c.relowner,'MEMBER')
"""
_COLUMNS = f"""
SELECT a.attnum, a.attname, pg_catalog.format_type(a.atttypid,a.atttypmod), NOT a.attnotnull
FROM pg_catalog.pg_attribute a
WHERE a.attrelid=%s::oid AND a.attnum>0 AND NOT a.attisdropped
ORDER BY a.attnum LIMIT {MAX_COLUMNS_PER_RELATION + 1}
"""
_PRIMARY_KEY = """
SELECT conkey FROM pg_catalog.pg_constraint
WHERE conrelid=%s::oid AND contype='p' LIMIT 2
"""
_FOREIGN_KEYS = f"""
SELECT c.conname,c.conrelid::bigint,c.confrelid::bigint,c.conkey,c.confkey,c.convalidated
FROM pg_catalog.pg_constraint c
WHERE c.contype='f' AND c.conrelid=ANY(%s::oid[]) AND c.confrelid=ANY(%s::oid[])
ORDER BY c.conrelid,c.conname LIMIT {MAX_FOREIGN_KEYS + 1}
"""


def _name(value: object) -> str:
    if not isinstance(value, str) or _IDENTIFIER.fullmatch(value) is None:
        raise SourceCatalogRejected("metadata")
    return value


def _positions(value: object, names: dict[int, str]) -> tuple[str, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_COLUMNS_PER_RELATION:
        raise SourceCatalogRejected("metadata")
    if any(type(position) is not int or position not in names for position in value):
        raise SourceCatalogRejected("metadata")
    if len(set(value)) != len(value):
        raise SourceCatalogRejected("metadata")
    return tuple(names[position] for position in value)


def validate_catalog_selection(selection: tuple[RelationName, ...]) -> None:
    if (
        type(selection) is not tuple
        or not 1 <= len(selection) <= MAX_RELATIONS
        or any(
            not isinstance(name, RelationName)
            or not isinstance(name.schema, str)
            or not isinstance(name.table, str)
            or _IDENTIFIER.fullmatch(name.schema) is None
            or _IDENTIFIER.fullmatch(name.table) is None
            or name.schema.startswith("pg_")
            or name.schema == "information_schema"
            for name in selection
        )
        or len(set(selection)) != len(selection)
    ):
        raise SourceCatalogRejected("selection")


async def require_postgres_reader(connection: psycopg.AsyncConnection[TupleRow]) -> None:
    if await (await connection.execute(_READER)).fetchone() != (True,):
        raise SourceCatalogRejected("reader")


async def configure_postgres_reader(connection: psycopg.AsyncConnection[TupleRow]) -> None:
    if connection.info.transaction_status != TransactionStatus.INTRANS:
        raise SourceCatalogRejected("reader")
    await connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
    await connection.execute("SET LOCAL search_path = pg_catalog")
    await connection.execute("SET LOCAL statement_timeout = '5s'")
    await connection.execute("SET LOCAL lock_timeout = '1s'")
    await connection.execute("SET LOCAL idle_in_transaction_session_timeout = '5s'")
    await require_postgres_reader(connection)


async def require_postgres_relation(
    connection: psycopg.AsyncConnection[TupleRow], name: RelationName
) -> int:
    validate_catalog_selection((name,))
    row = await (await connection.execute(_RELATION, (name.schema, name.table))).fetchone()
    if row is None or len(row) != 1 or type(row[0]) is not int or row[0] <= 0:
        raise SourceCatalogRejected("relation")
    return row[0]


async def discover_postgres_catalog(
    connection: psycopg.AsyncConnection[TupleRow], selection: tuple[RelationName, ...]
) -> DiscoveredCatalog:
    """Internal metadata-only inspection; caller still owes live source/object authorization."""
    validate_catalog_selection(selection)
    if connection.info.transaction_status != TransactionStatus.IDLE:
        raise SourceCatalogRejected("reader")
    if not 170000 <= connection.info.server_version < 180000:
        raise SourceCatalogRejected("server")
    try:
        async with asyncio.timeout(10), connection.transaction():
            await configure_postgres_reader(connection)
            relations: list[DiscoveredRelation] = []
            by_oid: dict[int, tuple[RelationName, dict[int, str]]] = {}
            total_columns = 0
            for name in sorted(selection):
                oid = await require_postgres_relation(connection, name)
                if oid in by_oid:
                    raise SourceCatalogRejected("relation")
                rows = await (await connection.execute(_COLUMNS, (oid,))).fetchall()
                total_columns += len(rows)
                if (
                    not 1 <= len(rows) <= MAX_COLUMNS_PER_RELATION
                    or total_columns > MAX_TOTAL_COLUMNS
                ):
                    raise SourceCatalogRejected("bound")
                names: dict[int, str] = {}
                columns: list[DiscoveredColumn] = []
                for position, column_name, type_name, nullable in rows:
                    if (
                        type(position) is not int
                        or position <= 0
                        or position in names
                        or not isinstance(type_name, str)
                        or not 1 <= len(type_name) <= MAX_TYPE_NAME_LENGTH
                        or type(nullable) is not bool
                    ):
                        raise SourceCatalogRejected("metadata")
                    names[position] = _name(column_name)
                    columns.append(DiscoveredColumn(names[position], type_name, nullable))
                if len({column.name for column in columns}) != len(columns):
                    raise SourceCatalogRejected("metadata")
                keys = await (await connection.execute(_PRIMARY_KEY, (oid,))).fetchall()
                if len(keys) > 1:
                    raise SourceCatalogRejected("metadata")
                primary_key = _positions(keys[0][0], names) if keys else ()
                relations.append(DiscoveredRelation(name, tuple(columns), primary_key))
                by_oid[oid] = name, names
            identifiers = list(by_oid)
            rows = await (
                await connection.execute(_FOREIGN_KEYS, (identifiers, identifiers))
            ).fetchall()
            if len(rows) > MAX_FOREIGN_KEYS:
                raise SourceCatalogRejected("bound")
            foreign_keys: list[DiscoveredForeignKey] = []
            for key, source_oid, target_oid, source_positions, target_positions, validated in rows:
                if (
                    type(source_oid) is not int
                    or source_oid not in by_oid
                    or type(target_oid) is not int
                    or target_oid not in by_oid
                    or type(validated) is not bool
                ):
                    raise SourceCatalogRejected("metadata")
                source, source_names = by_oid[source_oid]
                target, target_names = by_oid[target_oid]
                source_columns = _positions(source_positions, source_names)
                target_columns = _positions(target_positions, target_names)
                if len(source_columns) != len(target_columns):
                    raise SourceCatalogRejected("metadata")
                foreign_keys.append(
                    DiscoveredForeignKey(
                        _name(key), source, source_columns, target, target_columns, validated
                    )
                )
            return DiscoveredCatalog(
                tuple(relations),
                tuple(sorted(foreign_keys, key=lambda key: (key.source, key.name))),
            )
    except (psycopg.Error, TimeoutError):
        raise SourceCatalogUnavailable() from None
