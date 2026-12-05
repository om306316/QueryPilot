from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlglot import exp

from ai_engine.analytics.calendar import (
    CalendarMonth,
    CompleteMonthWindow,
    complete_calendar_months,
)
from ai_engine.intake.contracts import IntentCandidate, MetricReference
from ai_engine.sql.admission import AuthorizedRelation, Binding, SQLAdmission, admit_postgres
from backend.app.connectors.postgres_catalog import RelationName
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.semantic_metrics import CountFormula, MetricDraft, SumFormula
from backend.app.security.source_policy import (
    SourceAction,
    SourceConflict,
    SourceScope,
    SourceUnavailable,
)
from backend.app.services.column_policy import ColumnPolicyState, load_visible_catalog
from backend.app.services.semantic_metrics import load_approved_metric, require_visible_metric
from backend.app.services.source_grants import (
    SourceAccessFence,
    authorize_source_in_transaction,
)


class MetricPlanningRejected(ValueError):
    def __init__(self) -> None:
        super().__init__("Metric planning selection or output shape is unsupported.")


def selected_metric(
    definition: MetricDraft,
    dimensions: tuple[str, ...] | None,
) -> MetricDraft:
    if dimensions is None:
        return definition
    available = {dimension.name: dimension for dimension in definition.dimensions}
    if (
        type(dimensions) is not tuple
        or any(type(name) is not str or name not in available for name in dimensions)
        or len(set(dimensions)) != len(dimensions)
    ):
        raise MetricPlanningRejected()
    return definition.model_copy(
        update={
            "dimensions": tuple(available[name] for name in dimensions),
        }
    )


@dataclass(frozen=True)
class MetricMonthPlan:
    month: CalendarMonth
    admission: SQLAdmission = field(repr=False)


@dataclass(frozen=True)
class MetricQueryPlan:
    source_id: UUID
    metric_version_id: UUID
    approval_id: UUID
    source_fence: SourceAccessFence
    column_policy: ColumnPolicyState
    calendar: CompleteMonthWindow
    queries: tuple[MetricMonthPlan, ...] = field(repr=False)
    status: Literal["requires_execution_gates"] = "requires_execution_gates"


def _identifier(name: str) -> exp.Identifier:
    return exp.Identifier(this=name, quoted=True)


def _column(name: str) -> exp.Column:
    return exp.Column(this=_identifier(name))


def compile_metric_month(
    definition: MetricDraft,
    month: CalendarMonth,
    relation: AuthorizedRelation,
    *,
    max_rows: int = 1000,
) -> SQLAdmission:
    """Internal pure compilation; the caller must provide actual query-authorized metadata."""
    if (
        type(max_rows) is not int
        or not 1 <= max_rows <= 1000
        or definition.relation.schema_name != relation.schema
        or definition.relation.table != relation.table
        or any(dimension.name == "metric_value" for dimension in definition.dimensions)
        or month.start_utc.utcoffset() is None
        or month.end_utc.utcoffset() is None
        or month.start_utc >= month.end_utc
    ):
        raise MetricPlanningRejected()
    measure: exp.Expr
    if isinstance(definition.formula, SumFormula):
        measure = exp.Sum(this=_column(definition.formula.column))
    elif isinstance(definition.formula, CountFormula):
        measure = exp.Count(this=exp.Star())
    else:
        raise MetricPlanningRejected()
    tree = exp.Select(
        expressions=[
            *(
                exp.Alias(this=_column(dimension.column), alias=_identifier(dimension.name))
                for dimension in definition.dimensions
            ),
            exp.Alias(this=measure, alias=_identifier("metric_value")),
        ]
    )
    tree.set(
        "from_",
        exp.From(
            this=exp.Table(
                this=_identifier(relation.table),
                db=_identifier(relation.schema),
            )
        ),
    )
    condition: exp.Expr = exp.And(
        this=exp.GTE(
            this=_column(definition.date_column), expression=exp.Placeholder(this="period_start")
        ),
        expression=exp.LT(
            this=_column(definition.date_column), expression=exp.Placeholder(this="period_end")
        ),
    )
    bindings = [
        Binding("period_start", month.start_utc),
        Binding("period_end", month.end_utc),
    ]
    if isinstance(definition.formula, SumFormula):
        condition = exp.And(
            this=condition,
            expression=exp.EQ(
                this=_column(definition.formula.currency_column),
                expression=exp.Placeholder(this="currency"),
            ),
        )
        bindings.append(Binding("currency", definition.formula.currency))
    for index, item in enumerate(definition.filters):
        name = f"filter_{index}"
        condition = exp.And(
            this=condition,
            expression=exp.EQ(
                this=_column(item.column),
                expression=exp.Placeholder(this=name),
            ),
        )
        bindings.append(Binding(name, item.equals))
    tree.set("where", exp.Where(this=condition))
    if definition.dimensions:
        tree.set(
            "group",
            exp.Group(
                expressions=[_column(dimension.column) for dimension in definition.dimensions]
            ),
        )
        tree.set(
            "order",
            exp.Order(
                expressions=[
                    exp.Ordered(this=_column(dimension.name), desc=False, nulls_first=False)
                    for dimension in definition.dimensions
                ]
            ),
        )
    tree.set("limit", exp.Limit(expression=exp.Literal.number(max_rows)))
    return admit_postgres(
        tree.sql(dialect="postgres", identify=True),
        relation,
        tuple(bindings),
        max_rows=max_rows,
    )


class MetricPlanningService:
    """Current permission observation and SQL admission only; no executor or decryptor."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def plan(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        key: str,
        *,
        expected_metric_version_id: UUID,
        reference_clock: datetime,
        timezone: str,
        months: int = 2,
        max_rows: int = 1000,
        dimensions: tuple[str, ...] | None = None,
    ) -> MetricQueryPlan:
        return await self._plan(
            identity,
            source_id,
            key,
            expected_metric_version_id=expected_metric_version_id,
            reference_clock=reference_clock,
            timezone=timezone,
            months=months,
            max_rows=max_rows,
            dimensions=dimensions,
        )

    async def plan_candidate(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        key: str,
        *,
        expected_metric_version_id: UUID,
        candidate: IntentCandidate,
        max_rows: int = 1000,
    ) -> MetricQueryPlan:
        if len(candidate.calendar.months) not in (1, 2, 6):
            raise MetricPlanningRejected()
        return await self._plan(
            identity,
            source_id,
            key,
            expected_metric_version_id=expected_metric_version_id,
            reference_clock=candidate.calendar.reference_clock_utc,
            timezone=candidate.calendar.timezone,
            months=len(candidate.calendar.months),
            max_rows=max_rows,
            dimensions=candidate.dimensions,
            candidate=candidate,
        )

    async def _plan(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        key: str,
        *,
        expected_metric_version_id: UUID,
        reference_clock: datetime,
        timezone: str,
        months: int,
        max_rows: int,
        dimensions: tuple[str, ...] | None,
        candidate: IntentCandidate | None = None,
    ) -> MetricQueryPlan:
        if type(months) is not int or not 1 <= months <= 6:
            raise MetricPlanningRejected()
        calendar = complete_calendar_months(
            reference_clock=reference_clock,
            timezone=timezone,
            count=months,
        )
        async with self._sessions.begin() as session:
            access, metadata_fence = await authorize_source_in_transaction(
                session,
                identity,
                source_id,
                SourceScope.CATALOG_READ,
            )
            catalog, metadata, _ = await load_visible_catalog(session, access, metadata_fence)
            metric = await load_approved_metric(session, access, source_id, key, catalog, metadata)
            if metric.version.id != expected_metric_version_id:
                raise SourceConflict()
            if candidate is not None and (
                candidate.metrics != (MetricReference(id=key, revision=metric.version.revision),)
                or not isinstance(metric.definition.formula, SumFormula)
                or candidate.currency != metric.definition.formula.currency
                or candidate.calendar != calendar
            ):
                raise MetricPlanningRejected()
            definition = selected_metric(metric.definition, dimensions)
            access, query_fence = await authorize_source_in_transaction(
                session,
                identity,
                source_id,
                SourceScope.QUERY_EXECUTE,
            )
            query_catalog, query_metadata, query_policy = await load_visible_catalog(
                session,
                access,
                query_fence,
                scope=SourceScope.QUERY_EXECUTE,
            )
            if query_catalog.id != metric.version.catalog_version_id:
                raise SourceUnavailable()
            require_visible_metric(definition, query_metadata)
            relation = next(
                item
                for item in query_metadata.relations
                if item.name
                == RelationName(definition.relation.schema_name, definition.relation.table)
            )
            names = {definition.date_column, *definition.grain}
            names.update(item.column for item in definition.dimensions)
            names.update(item.column for item in definition.filters)
            if isinstance(definition.formula, SumFormula):
                names.update((definition.formula.column, definition.formula.currency_column))
            authorized = AuthorizedRelation(
                query_catalog.id,
                relation.name.schema,
                relation.name.table,
                frozenset(names),
            )
            queries = tuple(
                MetricMonthPlan(
                    month,
                    compile_metric_month(
                        definition,
                        month,
                        authorized,
                        max_rows=max_rows,
                    ),
                )
                for month in calendar.months
            )
            await AuditRepository(session, access).record(
                SourceAction.METRIC_PLANNED,
                "allowed",
                metric.version.id,
            )
            return MetricQueryPlan(
                source_id,
                metric.version.id,
                metric.approval_id,
                query_fence,
                query_policy,
                calendar,
                queries,
            )
