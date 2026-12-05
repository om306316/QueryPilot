from datetime import timedelta
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_engine.sql.admission import AuthorizedRelation, SQLAdmission, SQLRejected
from backend.app.connectors.postgres_estimates import require_exact_admission
from backend.app.connectors.postgres_row_scope import SourceRowScope
from backend.app.models import (
    MetricPlanRecord,
    QueryReservation,
    SourceRowMapping,
    SourceRowMappingRevocation,
)
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.query_reservations import (
    QueryReservationAction,
    QueryReservationConflict,
    QueryReservationReceipt,
    QueryReservationUnavailable,
)
from backend.app.services.metric_plan_payloads import PlanStatement
from backend.app.services.metric_plan_records import (
    MetricPlanReader,
    _current_pins,
    _live_job,
)
from backend.app.services.source_row_mapping import SourceMappingReader


def require_mapped_statement(statement: PlanStatement, scope: SourceRowScope) -> None:
    mapped_statement_admission(statement, scope)


def mapped_statement_admission(
    statement: PlanStatement, scope: SourceRowScope
) -> tuple[SQLAdmission, AuthorizedRelation]:
    try:
        admission = SQLAdmission(
            statement.sql,
            statement.sql_sha256,
            tuple(binding.binding() for binding in statement.bindings),
            statement.schema_version_id,
            statement.resolved_columns,
            statement.row_limit,
            statement.dialect,
            statement.status,
            statement.policy_version,
        )
        relation = AuthorizedRelation(
            statement.schema_version_id,
            scope.relation.schema,
            scope.relation.table,
            frozenset(statement.resolved_columns),
        )
        require_exact_admission(admission, relation)
        return admission, relation
    except SQLRejected:
        raise QueryReservationUnavailable() from None


class QueryReservationWriter:
    """One immutable intent per owned staged statement; no estimate or source dispatch."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        plans: MetricPlanReader,
        mappings: SourceMappingReader,
    ) -> None:
        self._sessions, self._plans, self._mappings = sessions, plans, mappings

    async def reserve(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        mapping_id: UUID,
        statement_index: int,
    ) -> QueryReservationReceipt:
        if type(statement_index) is not int or not 0 <= statement_index <= 5:
            raise QueryReservationUnavailable()
        payload = await self._plans.read(identity, lease)
        if statement_index >= len(payload.queries):
            raise QueryReservationUnavailable()
        scope = await self._mappings.resolve(
            identity,
            payload.source_id,
            mapping_id,
            expected_catalog_version_id=payload.column_policy.catalog_version_id,
            expected_credential_version_id=payload.source_fence.credential_version_id,
        )
        statement = payload.queries[statement_index]
        require_mapped_statement(statement, scope)
        async with self._sessions.begin() as session:
            access, now, deadline = await _live_job(session, identity, lease)
            row = await session.scalar(
                select(MetricPlanRecord).where(
                    MetricPlanRecord.organization_id == access.organization_id,
                    MetricPlanRecord.creator_membership_id == access.membership_id,
                    MetricPlanRecord.job_id == lease.job_id,
                    MetricPlanRecord.lease_token == lease.token,
                )
            )
            if (
                row is None
                or row.expires_at <= now
                or row.source_id != payload.source_id
                or row.catalog_version_id != payload.column_policy.catalog_version_id
                or row.credential_version_id != payload.source_fence.credential_version_id
            ):
                raise QueryReservationUnavailable()
            await _current_pins(session, identity, row)
            if (
                await session.scalar(
                    select(QueryReservation.id).where(
                        QueryReservation.plan_id == row.id,
                        QueryReservation.statement_index == statement_index,
                    )
                )
                is not None
            ):
                raise QueryReservationConflict()
            mapping = await session.scalar(
                select(SourceRowMapping).where(
                    SourceRowMapping.id == mapping_id,
                    SourceRowMapping.organization_id == access.organization_id,
                    SourceRowMapping.source_id == row.source_id,
                    SourceRowMapping.catalog_version_id == row.catalog_version_id,
                    SourceRowMapping.credential_version_id == row.credential_version_id,
                    ~select(SourceRowMappingRevocation.id)
                    .where(
                        SourceRowMappingRevocation.id == mapping_id,
                        SourceRowMappingRevocation.organization_id == access.organization_id,
                    )
                    .exists(),
                )
            )
            if (
                mapping is None
                or mapping.schema_name != scope.relation.schema
                or mapping.table_name != scope.relation.table
                or mapping.tenant_column != scope.tenant_column
            ):
                raise QueryReservationUnavailable()
            reservation = QueryReservation(
                id=uuid4(),
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                job_id=lease.job_id,
                lease_token=lease.token,
                plan_id=row.id,
                source_id=row.source_id,
                mapping_id=mapping_id,
                statement_index=statement_index,
                created_at=now,
                expires_at=min(deadline, row.expires_at, now + timedelta(seconds=10)),
            )
            session.add(reservation)
            await session.flush()
            await AuditRepository(session, access).record(
                QueryReservationAction.RESERVED, "allowed", reservation.id
            )
            return QueryReservationReceipt(
                reservation.id, row.id, mapping_id, statement_index, now, reservation.expires_at
            )
