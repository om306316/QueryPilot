import hashlib
import math
import re
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from typing import Literal
from uuid import UUID

import sqlglot
from sqlglot import exp
from sqlglot.dialects.postgres import Postgres
from sqlglot.errors import ErrorLevel, ParseError, TokenError, UnsupportedError
from sqlglot.parsers.postgres import PostgresParser

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}", re.ASCII)
_SELECT_ARGS = frozenset({"expressions", "from_", "where", "group", "having", "order", "limit"})
_TABLE_ARGS = frozenset({"this", "db", "alias"})
_SCALAR_TYPES = (str, int, float, bool, Decimal, date, datetime)
_ARGS: dict[type[exp.Expr], frozenset[str]] = {
    exp.Select: _SELECT_ARGS,
    exp.From: frozenset({"this"}),
    exp.Table: _TABLE_ARGS,
    exp.TableAlias: frozenset({"this"}),
    exp.Identifier: frozenset({"this", "quoted"}),
    exp.Column: frozenset({"this", "table"}),
    exp.Alias: frozenset({"this", "alias"}),
    exp.Group: frozenset({"expressions"}),
    exp.Order: frozenset({"expressions"}),
    exp.Ordered: frozenset({"this", "desc", "nulls_first"}),
    exp.Limit: frozenset({"expression"}),
    exp.Literal: frozenset({"this", "is_string"}),
    exp.Placeholder: frozenset({"this"}),
    exp.Star: frozenset(),
    exp.Null: frozenset(),
    exp.Count: frozenset({"this", "big_int"}),
    exp.Div: frozenset({"this", "expression", "typed", "safe"}),
    exp.Is: frozenset({"this", "expression", "negate"}),
}
_node: type[exp.Expr]
for _node in (
    exp.Where,
    exp.Having,
    exp.Sum,
    exp.Avg,
    exp.Min,
    exp.Max,
    exp.Paren,
    exp.Not,
    exp.Neg,
):
    _ARGS[_node] = frozenset({"this"})
for _node in (
    exp.And,
    exp.Or,
    exp.EQ,
    exp.NEQ,
    exp.GT,
    exp.GTE,
    exp.LT,
    exp.LTE,
    exp.Add,
    exp.Sub,
    exp.Mul,
):
    _ARGS[_node] = frozenset({"this", "expression"})

type BoundValue = str | int | float | bool | Decimal | date | datetime | None


class SQLRejected(Exception):
    def __init__(self, rule: str) -> None:
        self.rule = rule
        super().__init__(f"SQL rejected: {rule}.")


class _AdmissionPostgres(Postgres):
    class Parser(PostgresParser):
        def _warn_unsupported(self) -> None:
            # SQLGlot's fallback warning includes raw SQL; reject before it can log.
            raise SQLRejected("unsupported_statement")


@dataclass(frozen=True)
class AuthorizedRelation:
    """Trusted, already grant-filtered base-table catalog input, not model/request data."""

    schema_version_id: UUID
    schema: str
    table: str
    columns: frozenset[str]


@dataclass(frozen=True)
class Binding:
    name: str
    value: BoundValue = field(repr=False)


@dataclass(frozen=True)
class SQLAdmission:
    sql: str = field(repr=False)
    sql_sha256: str
    bindings: tuple[Binding, ...] = field(repr=False)
    schema_version_id: UUID
    resolved_columns: tuple[str, ...]
    row_limit: int
    dialect: Literal["postgres"] = "postgres"
    status: Literal["requires_execution_gates"] = "requires_execution_gates"
    policy_version: Literal["postgres-single-table-v1"] = "postgres-single-table-v1"


def _name(identifier: exp.Expression | None) -> str:
    if not isinstance(identifier, exp.Identifier):
        raise SQLRejected("unsupported_identifier")
    name = identifier.name
    if _IDENTIFIER.fullmatch(name) is None:
        raise SQLRejected("unsupported_identifier")
    return name if identifier.args.get("quoted") else name.lower()


def _validate_catalog(relation: AuthorizedRelation) -> None:
    names = (relation.schema, relation.table, *relation.columns)
    if (
        not 1 <= len(relation.columns) <= 256
        or any(_IDENTIFIER.fullmatch(name) is None for name in names)
        or relation.schema.lower().startswith("pg_")
        or relation.schema.lower() == "information_schema"
    ):
        raise SQLRejected("unsupported_catalog")


def _validate_bindings(bindings: tuple[Binding, ...]) -> dict[str, BoundValue]:
    if len(bindings) > 64:
        raise SQLRejected("binding_budget")
    values: dict[str, BoundValue] = {}
    for binding in bindings:
        if _IDENTIFIER.fullmatch(binding.name) is None or binding.name in values:
            raise SQLRejected("invalid_binding")
        value = binding.value
        if value is not None and type(value) not in _SCALAR_TYPES:
            raise SQLRejected("invalid_binding")
        if isinstance(value, str):
            try:
                encoded = value.encode("utf-8")
            except UnicodeEncodeError:
                raise SQLRejected("invalid_binding") from None
            if len(encoded) > 4096 or "\x00" in value:
                raise SQLRejected("binding_budget")
        if isinstance(value, int) and not -(2**63) <= value < 2**63:
            raise SQLRejected("invalid_binding")
        if isinstance(value, float) and not math.isfinite(value):
            raise SQLRejected("invalid_binding")
        if isinstance(value, Decimal):
            exponent = value.as_tuple().exponent
            if (
                not value.is_finite()
                or not isinstance(exponent, int)
                or len(value.as_tuple().digits) > 38
                or not -38 <= exponent <= 38
            ):
                raise SQLRejected("invalid_binding")
        if isinstance(value, datetime) and (value.tzinfo is None or value.utcoffset() is None):
            raise SQLRejected("invalid_binding")
        values[binding.name] = value
    return values


def admit_postgres(
    sql: str,
    relation: AuthorizedRelation,
    bindings: tuple[Binding, ...] = (),
    *,
    max_rows: int = 1000,
) -> SQLAdmission:
    """Admit a deliberately narrow grammar, never approve or execute a query."""
    if type(max_rows) is not int or not 1 <= max_rows <= 1000:
        raise ValueError("Row cap must be an integer between 1 and 1000")
    try:
        size = len(sql.encode("utf-8"))
    except UnicodeEncodeError:
        raise SQLRejected("invalid_sql_encoding") from None
    if not 1 <= size <= 8192:
        raise SQLRejected("sql_budget")
    _validate_catalog(relation)
    values = _validate_bindings(bindings)
    try:
        statements = sqlglot.parse(sql, read=_AdmissionPostgres, error_level=ErrorLevel.RAISE)
    except (ParseError, TokenError, RecursionError):
        raise SQLRejected("parse_failed") from None
    if len(statements) != 1 or type(statements[0]) is not exp.Select:
        raise SQLRejected("one_select_required")
    tree = statements[0]
    if any(value and key not in _SELECT_ARGS for key, value in tree.args.items()):
        raise SQLRejected("unsupported_select")
    nodes = []
    for node in tree.walk():
        nodes.append(node)
        if len(nodes) > 256:
            raise SQLRejected("ast_budget")
        if type(node) not in _ARGS:
            raise SQLRejected("unsupported_syntax")
        if any(
            value is not None and value != [] and key not in _ARGS[type(node)]
            for key, value in node.args.items()
        ):
            raise SQLRejected("unsupported_syntax_arguments")
        if isinstance(node, exp.Select) and node is not tree:
            raise SQLRejected("single_scope_required")
        node.comments = None
        depth, parent = 0, node.parent
        while parent is not None:
            depth, parent = depth + 1, parent.parent
            if depth > 16:
                raise SQLRejected("nesting_budget")
    tables = list(tree.find_all(exp.Table))
    if len(tables) != 1:
        raise SQLRejected("one_relation_required")
    table = tables[0]
    if any(value and key not in _TABLE_ARGS for key, value in table.args.items()):
        raise SQLRejected("unsupported_relation")
    if _name(table.args.get("db")) != relation.schema or _name(table.this) != relation.table:
        raise SQLRejected("unauthorized_relation")
    table_alias = table.args.get("alias")
    qualifier = relation.table
    if table_alias is not None:
        if not isinstance(table_alias, exp.TableAlias) or table_alias.args.get("columns"):
            raise SQLRejected("unsupported_alias")
        qualifier = _name(table_alias.this)
    aliases: set[str] = set()
    if not 1 <= len(tree.expressions) <= 32:
        raise SQLRejected("projection_budget")
    for expression in tree.expressions:
        if isinstance(expression, exp.Alias):
            name = _name(expression.args.get("alias"))
            if name in aliases:
                raise SQLRejected("duplicate_alias")
            aliases.add(name)
    used_bindings, columns = set(), set()
    original_limit = tree.args.get("limit")
    limit_value = original_limit.expression if isinstance(original_limit, exp.Limit) else None
    row_limit = max_rows
    for node in nodes:
        if isinstance(node, exp.Identifier):
            _name(node)
            if not isinstance(node.parent, exp.Placeholder):
                node.set("this", _name(node))
        if isinstance(node, exp.Column):
            name = _name(node.this)
            table_name = node.args.get("table")
            if node.args.get("db") or node.args.get("catalog"):
                raise SQLRejected("unsupported_column_qualification")
            if table_name is not None and _name(table_name) != qualifier:
                raise SQLRejected("unauthorized_column")
            if table_name is None and type(node.parent) is exp.Ordered and name in aliases:
                continue
            if name not in relation.columns:
                raise SQLRejected("unauthorized_column")
            columns.add(name)
        elif isinstance(node, exp.Star):
            if (
                type(node.parent) is not exp.Count
                or node.parent.this is not node
                or any(value is not None for value in node.args.values())
            ):
                raise SQLRejected("star_projection_forbidden")
        elif isinstance(node, exp.Placeholder):
            raw = node.this
            name = raw.name if isinstance(raw, exp.Identifier) else raw
            if not isinstance(name, str) or name not in values:
                raise SQLRejected("binding_mismatch")
            used_bindings.add(name)
        elif isinstance(node, exp.Literal):
            if (
                node is not limit_value
                or node.is_string
                or not node.this.isascii()
                or not node.this.isdigit()
            ):
                raise SQLRejected("literal_requires_binding")
            parsed = int(node.this)
            if not 1 <= parsed <= 2**31 - 1:
                raise SQLRejected("invalid_limit")
            row_limit = min(max_rows, parsed)
    if used_bindings != values.keys():
        raise SQLRejected("binding_mismatch")
    tree.set("limit", exp.Limit(expression=exp.Literal.number(row_limit)))
    try:
        canonical = tree.sql(dialect="postgres", identify=True, unsupported_level=ErrorLevel.RAISE)
        reparsed = sqlglot.parse_one(
            canonical, read=_AdmissionPostgres, error_level=ErrorLevel.RAISE
        )
    except UnsupportedError:
        raise SQLRejected("unsupported_rendering") from None
    except (ParseError, TokenError, RecursionError):
        raise SQLRejected("canonical_parse_failed") from None
    if any(type(node) not in _ARGS for node in reparsed.walk()):
        raise SQLRejected("canonical_shape_changed")
    # This return value is not a signed, authorized or executable approval artifact.
    return SQLAdmission(
        canonical,
        hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        tuple(sorted(bindings, key=lambda binding: binding.name)),
        relation.schema_version_id,
        tuple(sorted(columns)),
        row_limit,
    )
