import json
import re
from typing import Literal
from uuid import uuid4

import psycopg
from psycopg.rows import TupleRow
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ai_engine.sql.admission import AuthorizedRelation, Binding, SQLAdmission, SQLRejected
from ai_engine.sql.explain import EstimateDisposition, EstimatePolicy, ExplainAssessment
from backend.app.connectors.postgres_catalog import RelationName
from backend.app.connectors.postgres_estimates import (
    assess_admitted_statement,
    require_exact_admission,
)
from backend.app.connectors.postgres_row_scope import (
    SourceRowScope,
    postgres_row_scoped_transaction,
)
from backend.app.services.metric_plan_payloads import PlanBinding

MAX_RESULT_BYTES = 131072
_COLUMN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}", re.ASCII)


class SourceResultRejected(Exception):
    def __init__(self) -> None:
        super().__init__("Source result shape or budget is unsupported.")


class SourceQueryEstimateRejected(Exception):
    def __init__(self, disposition: EstimateDisposition) -> None:
        self.disposition = disposition
        super().__init__("Source query estimate requires review or rejection.")


class SourceQueryResult(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)

    version: Literal["source-query-result-v1"] = "source-query-result-v1"
    sql_sha256: str
    estimate: ExplainAssessment
    columns: tuple[str, ...]
    rows: tuple[tuple[PlanBinding, ...], ...] = Field(repr=False)
    status: Literal["requires_protected_result_persistence"] = (
        "requires_protected_result_persistence"
    )


def encode_result_row(
    row: TupleRow, columns: tuple[str, ...]
) -> tuple[tuple[PlanBinding, ...], int]:
    if len(row) != len(columns):
        raise SourceResultRejected()
    try:
        encoded = tuple(
            PlanBinding.from_binding(Binding(name, value))
            for name, value in zip(columns, row, strict=True)
        )
        size = len(
            json.dumps(
                [cell.model_dump(mode="json") for cell in encoded],
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        )
        return encoded, size
    except (ValidationError, SQLRejected, ValueError, OverflowError):
        raise SourceResultRejected() from None


def _require_scoped_admission(
    admission: SQLAdmission,
    relation: AuthorizedRelation,
    scope: SourceRowScope,
) -> None:
    require_exact_admission(admission, relation)
    if scope.relation != RelationName(relation.schema, relation.table):
        raise SourceResultRejected()


async def probe_postgres_scoped_statement(
    connection: psycopg.AsyncConnection[TupleRow],
    admission: SQLAdmission,
    relation: AuthorizedRelation,
    scope: SourceRowScope,
    *,
    policy: EstimatePolicy | None = None,
) -> ExplainAssessment:
    """Plain EXPLAIN only; caller owes current probe/resolution/deadline authority."""
    _require_scoped_admission(admission, relation, scope)
    async with postgres_row_scoped_transaction(connection, scope):
        return await assess_admitted_statement(connection, admission, relation, policy=policy)


async def read_postgres_scoped_query(
    connection: psycopg.AsyncConnection[TupleRow],
    admission: SQLAdmission,
    relation: AuthorizedRelation,
    scope: SourceRowScope,
    *,
    policy: EstimatePolicy | None = None,
) -> SourceQueryResult:
    """Internal supplied-connection primitive; caller owes current control-plane effect gates."""
    _require_scoped_admission(admission, relation, scope)
    async with postgres_row_scoped_transaction(connection, scope):
        estimate = await assess_admitted_statement(connection, admission, relation, policy=policy)
        if estimate.disposition != EstimateDisposition.WITHIN_ESTIMATE:
            raise SourceQueryEstimateRejected(estimate.disposition)
        async with connection.cursor(name="qp_result_" + uuid4().hex) as cursor:
            await cursor.execute(
                admission.sql, {binding.name: binding.value for binding in admission.bindings}
            )
            if cursor.description is None:
                raise SourceResultRejected()
            columns = tuple(column.name for column in cursor.description)
            if (
                not 1 <= len(columns) <= 32
                or len(set(columns)) != len(columns)
                or any(type(name) is not str or _COLUMN.fullmatch(name) is None for name in columns)
            ):
                raise SourceResultRejected()
            empty = SourceQueryResult(
                sql_sha256=admission.sql_sha256, estimate=estimate, columns=columns, rows=()
            )
            byte_count = len(empty.model_dump_json().encode("utf-8"))
            rows: list[tuple[PlanBinding, ...]] = []
            while batch := await cursor.fetchmany(min(32, admission.row_limit + 1 - len(rows))):
                for row in batch:
                    if len(rows) >= admission.row_limit:
                        raise SourceResultRejected()
                    encoded, size = encode_result_row(row, columns)
                    byte_count += size + bool(rows)
                    if byte_count > MAX_RESULT_BYTES:
                        raise SourceResultRejected()
                    rows.append(encoded)
            result = empty.model_copy(update={"rows": tuple(rows)})
            if len(result.model_dump_json().encode("utf-8")) != byte_count:
                raise SourceResultRejected()
            return result
