from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models import (
    MetricPlanRecord,
    QueryReservation,
    SourceProbeIssuedEffect,
    SourceRowMapping,
    SourceRowMappingRevocation,
)
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import TenantAccess, VerifiedIdentity
from backend.app.security.source_probe_effects import (
    SourceProbeAction,
    SourceProbeConflict,
    SourceProbeReceipt,
    SourceProbeUnavailable,
)
from backend.app.services.metric_plan_records import MetricPlanReader, _current_pins, _live_job
from backend.app.services.query_reservations import require_mapped_statement
from backend.app.services.source_row_mapping import SourceMappingReader


async def _current_reservation(
    session: AsyncSession,
    identity: VerifiedIdentity,
    lease: JobLease,
    reservation_id: UUID,
) -> tuple[TenantAccess, datetime, QueryReservation, MetricPlanRecord]:
    access, now, _ = await _live_job(session, identity, lease)
    reservation = await session.scalar(
        select(QueryReservation).where(
            QueryReservation.id == reservation_id,
            QueryReservation.organization_id == access.organization_id,
            QueryReservation.creator_membership_id == access.membership_id,
            QueryReservation.job_id == lease.job_id,
            QueryReservation.lease_token == lease.token,
        )
    )
    if reservation is None or reservation.expires_at <= now:
        raise SourceProbeUnavailable()
    plan = await session.scalar(
        select(MetricPlanRecord).where(
            MetricPlanRecord.id == reservation.plan_id,
            MetricPlanRecord.organization_id == access.organization_id,
            MetricPlanRecord.creator_membership_id == access.membership_id,
            MetricPlanRecord.job_id == lease.job_id,
            MetricPlanRecord.lease_token == lease.token,
            MetricPlanRecord.source_id == reservation.source_id,
        )
    )
    if plan is None or plan.expires_at <= now:
        raise SourceProbeUnavailable()
    await _current_pins(session, identity, plan)
    mapping = await session.scalar(
        select(SourceRowMapping.id).where(
            SourceRowMapping.id == reservation.mapping_id,
            SourceRowMapping.organization_id == access.organization_id,
            SourceRowMapping.source_id == plan.source_id,
            SourceRowMapping.catalog_version_id == plan.catalog_version_id,
            SourceRowMapping.credential_version_id == plan.credential_version_id,
            ~select(SourceRowMappingRevocation.id)
            .where(
                SourceRowMappingRevocation.id == reservation.mapping_id,
                SourceRowMappingRevocation.organization_id == access.organization_id,
            )
            .exists(),
        )
    )
    if mapping is None:
        raise SourceProbeUnavailable()
    return access, now, reservation, plan


class SourceProbeEffectLedger:
    """Irreversible plain-EXPLAIN intent only; never connect or approve SELECT."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        plans: MetricPlanReader,
        mappings: SourceMappingReader,
    ) -> None:
        self._sessions, self._plans, self._mappings = sessions, plans, mappings

    async def mark_issued(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        reservation_id: UUID,
    ) -> SourceProbeReceipt:
        async with self._sessions.begin() as session:
            _, _, reservation, plan = await _current_reservation(
                session, identity, lease, reservation_id
            )
            selection = (
                reservation.plan_id,
                reservation.mapping_id,
                reservation.statement_index,
                plan.source_id,
                plan.catalog_version_id,
                plan.credential_version_id,
            )
        payload = await self._plans.read(identity, lease)
        plan_id, mapping_id, index, source_id, catalog_id, credential_id = selection
        if (
            index >= len(payload.queries)
            or payload.source_id != source_id
            or payload.column_policy.catalog_version_id != catalog_id
            or payload.source_fence.credential_version_id != credential_id
        ):
            raise SourceProbeUnavailable()
        scope = await self._mappings.resolve(
            identity,
            source_id,
            mapping_id,
            expected_catalog_version_id=catalog_id,
            expected_credential_version_id=credential_id,
        )
        require_mapped_statement(payload.queries[index], scope)
        async with self._sessions.begin() as session:
            access, now, reservation, plan = await _current_reservation(
                session, identity, lease, reservation_id
            )
            if (
                reservation.plan_id != plan_id
                or reservation.mapping_id != mapping_id
                or reservation.statement_index != index
            ):
                raise SourceProbeUnavailable()
            if (
                await session.scalar(
                    select(SourceProbeIssuedEffect.id).where(
                        SourceProbeIssuedEffect.id == reservation_id,
                        SourceProbeIssuedEffect.organization_id == access.organization_id,
                        SourceProbeIssuedEffect.creator_membership_id == access.membership_id,
                    )
                )
                is not None
            ):
                raise SourceProbeConflict()
            effect = SourceProbeIssuedEffect(
                id=reservation.id,
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                job_id=reservation.job_id,
                lease_token=reservation.lease_token,
                plan_id=reservation.plan_id,
                source_id=reservation.source_id,
                mapping_id=reservation.mapping_id,
                statement_index=index,
                created_at=now,
                expires_at=min(reservation.expires_at, plan.expires_at),
                kind="plain_explain",
            )
            session.add(effect)
            await session.flush()
            await AuditRepository(session, access).record(
                SourceProbeAction.ISSUED, "allowed", effect.id
            )
            return SourceProbeReceipt(
                effect.id, effect.plan_id, effect.mapping_id, index, now, effect.expires_at
            )
