import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_engine.sql.explain import EstimatePolicy, ExplainAssessment
from backend.app.connectors.credentials import CredentialEnvelope
from backend.app.models import (
    MetricPlanRecord,
    QueryReservation,
    SourceProbeCredentialResolution,
    SourceProbeEstimateRecord,
    SourceProbeIssuedEffect,
    SourceRowMapping,
    SourceRowMappingRevocation,
)
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import TenantAccess, VerifiedIdentity
from backend.app.security.source_probe_effects import SourceProbeAction, SourceProbeUnavailable
from backend.app.security.source_probe_observations import (
    SourceProbeEstimateDecryptor,
    SourceProbeEstimateEncryptor,
    SourceProbeEstimatePayload,
    SourceProbeObservationContext,
    SourceProbeObservationProtectionError,
)
from backend.app.services.analysis_jobs import database_clock
from backend.app.services.metric_plan_records import MetricPlanReader, _current_pins, _live_job
from backend.app.services.query_reservations import require_mapped_statement
from backend.app.services.source_probe_credentials import _current_issued_probe
from backend.app.services.source_row_mapping import SourceMappingReader


class SourceProbeEstimateAlreadyStored(Exception):
    def __init__(self) -> None:
        super().__init__("Source probe estimate was already staged.")


@dataclass(frozen=True)
class SourceProbeEstimateReceipt:
    id: UUID
    created_at: datetime
    retain_until: datetime
    status: str = "requires_current_driver_evidence_and_cost_gate"


def estimate_record_context(row: SourceProbeEstimateRecord) -> SourceProbeObservationContext:
    return SourceProbeObservationContext(
        row.organization_id,
        row.creator_membership_id,
        row.job_id,
        row.lease_token,
        row.plan_id,
        row.id,
        row.mapping_id,
        row.source_id,
        row.catalog_version_id,
        row.credential_version_id,
        row.id,
        row.statement_index,
        row.sql_sha256,
        row.created_at,
        row.retain_until,
    )


class SourceProbeEstimateWriter:
    """Immutable encrypted staging, not trusted driver evidence or cost approval."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        plans: MetricPlanReader,
        mappings: SourceMappingReader,
        encryptor: SourceProbeEstimateEncryptor,
        *,
        policy: EstimatePolicy | None = None,
    ) -> None:
        self._sessions, self._plans, self._mappings = sessions, plans, mappings
        self._encryptor = encryptor
        self._policy = policy if policy is not None else EstimatePolicy()
        self._policy.__post_init__()

    async def _selection(
        self, session: AsyncSession, identity: VerifiedIdentity, lease: JobLease, probe_id: UUID
    ) -> tuple[TenantAccess, QueryReservation, MetricPlanRecord, SourceProbeIssuedEffect]:
        access, reservation, plan, probe = await _current_issued_probe(
            session, identity, lease, probe_id
        )
        now = await database_clock(session)
        resolved = await session.scalar(
            select(SourceProbeCredentialResolution.id).where(
                SourceProbeCredentialResolution.id == probe_id,
                SourceProbeCredentialResolution.organization_id == access.organization_id,
                SourceProbeCredentialResolution.creator_membership_id == access.membership_id,
                SourceProbeCredentialResolution.credential_version_id == plan.credential_version_id,
                SourceProbeCredentialResolution.expires_at > now,
            )
        )
        if resolved is None:
            raise SourceProbeUnavailable()
        if (
            await session.scalar(
                select(SourceProbeEstimateRecord.id).where(
                    SourceProbeEstimateRecord.id == probe_id,
                    SourceProbeEstimateRecord.organization_id == access.organization_id,
                    SourceProbeEstimateRecord.creator_membership_id == access.membership_id,
                )
            )
            is not None
        ):
            raise SourceProbeEstimateAlreadyStored()
        return access, reservation, plan, probe

    async def create(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        probe_id: UUID,
        assessment: ExplainAssessment,
    ) -> SourceProbeEstimateReceipt:
        if assessment.policy != self._policy:
            raise SourceProbeObservationProtectionError()
        async with self._sessions.begin() as session:
            _, reservation, plan, probe = await self._selection(session, identity, lease, probe_id)
            selection = (
                plan.id,
                plan.source_id,
                plan.catalog_version_id,
                plan.credential_version_id,
                reservation.mapping_id,
                reservation.statement_index,
                probe.expires_at,
            )
        plan_id, source_id, catalog_id, credential_id, mapping_id, index, deadline = selection
        payload = await self._plans.read(identity, lease)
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
        statement = payload.queries[index]
        require_mapped_statement(statement, scope)
        try:
            protected = SourceProbeEstimatePayload(
                sql_sha256=statement.sql_sha256, assessment=assessment
            )
        except ValidationError:
            raise SourceProbeObservationProtectionError() from None
        async with self._sessions.begin() as session:
            access, reservation, plan, probe = await self._selection(
                session, identity, lease, probe_id
            )
            if selection != (
                plan.id,
                plan.source_id,
                plan.catalog_version_id,
                plan.credential_version_id,
                reservation.mapping_id,
                reservation.statement_index,
                probe.expires_at,
            ):
                raise SourceProbeUnavailable()
            now = await database_clock(session)
            retain_until = now + timedelta(hours=1)
            context = SourceProbeObservationContext(
                access.organization_id,
                access.membership_id,
                lease.job_id,
                lease.token,
                plan_id,
                probe_id,
                mapping_id,
                source_id,
                catalog_id,
                credential_id,
                probe_id,
                index,
                statement.sql_sha256,
                now,
                retain_until,
            )
            try:
                async with asyncio.timeout(5):
                    envelope = await self._encryptor.encrypt(protected, context)
            except TimeoutError:
                raise SourceProbeObservationProtectionError() from None
            await self._selection(session, identity, lease, probe_id)
            if deadline <= await database_clock(session):
                raise SourceProbeUnavailable()
            session.add(
                SourceProbeEstimateRecord(
                    id=probe_id,
                    organization_id=access.organization_id,
                    creator_membership_id=access.membership_id,
                    job_id=lease.job_id,
                    lease_token=lease.token,
                    plan_id=plan_id,
                    source_id=source_id,
                    mapping_id=mapping_id,
                    credential_version_id=credential_id,
                    catalog_version_id=catalog_id,
                    statement_index=index,
                    sql_sha256=statement.sql_sha256,
                    created_at=now,
                    expires_at=deadline,
                    retain_until=retain_until,
                    kind="plain_explain",
                    key_id=envelope.key_id,
                    envelope_version=envelope.version,
                    wrapped_key=envelope.wrapped_key,
                    nonce=envelope.nonce,
                    ciphertext=envelope.ciphertext,
                )
            )
            await session.flush()
            await AuditRepository(session, access).record(
                SourceProbeAction.ESTIMATE_STAGED, "allowed", probe_id
            )
            return SourceProbeEstimateReceipt(probe_id, now, retain_until)


@dataclass(frozen=True)
class ReadSourceProbeEstimate:
    id: UUID
    retain_until: datetime
    payload: SourceProbeEstimatePayload = field(repr=False)
    status: str = "requires_current_driver_evidence_and_cost_gate"


class SourceProbeEstimateReader:
    """Read retained staging under current authority, never grant dispatch authority."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        plans: MetricPlanReader,
        mappings: SourceMappingReader,
        decryptor: SourceProbeEstimateDecryptor,
    ) -> None:
        self._sessions, self._plans, self._mappings = sessions, plans, mappings
        self._decryptor = decryptor

    async def _selection(
        self, session: AsyncSession, identity: VerifiedIdentity, lease: JobLease, probe_id: UUID
    ) -> tuple[TenantAccess, SourceProbeEstimateRecord]:
        access, now, _ = await _live_job(session, identity, lease)
        row = await session.scalar(
            select(SourceProbeEstimateRecord)
            .where(
                SourceProbeEstimateRecord.id == probe_id,
                SourceProbeEstimateRecord.organization_id == access.organization_id,
                SourceProbeEstimateRecord.creator_membership_id == access.membership_id,
                SourceProbeEstimateRecord.job_id == lease.job_id,
                SourceProbeEstimateRecord.lease_token == lease.token,
            )
            .execution_options(populate_existing=True)
        )
        now = await database_clock(session)
        if row is None or row.retain_until <= now:
            raise SourceProbeUnavailable()
        plan = await session.scalar(
            select(MetricPlanRecord).where(
                MetricPlanRecord.id == row.plan_id,
                MetricPlanRecord.organization_id == access.organization_id,
                MetricPlanRecord.creator_membership_id == access.membership_id,
                MetricPlanRecord.job_id == lease.job_id,
                MetricPlanRecord.lease_token == lease.token,
                MetricPlanRecord.source_id == row.source_id,
                MetricPlanRecord.catalog_version_id == row.catalog_version_id,
                MetricPlanRecord.credential_version_id == row.credential_version_id,
            )
        )
        if plan is None or plan.expires_at <= now:
            raise SourceProbeUnavailable()
        await _current_pins(session, identity, plan)
        mapping = await session.scalar(
            select(SourceRowMapping.id).where(
                SourceRowMapping.id == row.mapping_id,
                SourceRowMapping.organization_id == access.organization_id,
                SourceRowMapping.source_id == row.source_id,
                SourceRowMapping.catalog_version_id == row.catalog_version_id,
                SourceRowMapping.credential_version_id == row.credential_version_id,
                ~select(SourceRowMappingRevocation.id)
                .where(
                    SourceRowMappingRevocation.id == row.mapping_id,
                    SourceRowMappingRevocation.organization_id == access.organization_id,
                )
                .exists(),
            )
        )
        if mapping is None:
            raise SourceProbeUnavailable()
        return access, row

    async def read(
        self, identity: VerifiedIdentity, lease: JobLease, probe_id: UUID
    ) -> ReadSourceProbeEstimate:
        async with self._sessions.begin() as session:
            _, row = await self._selection(session, identity, lease, probe_id)
            context = estimate_record_context(row)
        plan = await self._plans.read(identity, lease)
        if (
            context.statement_index >= len(plan.queries)
            or plan.source_id != context.source_id
            or plan.column_policy.catalog_version_id != context.catalog_version_id
            or plan.source_fence.credential_version_id != context.credential_version_id
        ):
            raise SourceProbeUnavailable()
        statement = plan.queries[context.statement_index]
        if statement.sql_sha256 != context.sql_sha256:
            raise SourceProbeObservationProtectionError()
        scope = await self._mappings.resolve(
            identity,
            context.source_id,
            context.mapping_id,
            expected_catalog_version_id=context.catalog_version_id,
            expected_credential_version_id=context.credential_version_id,
        )
        require_mapped_statement(statement, scope)
        async with self._sessions.begin() as session:
            access, row = await self._selection(session, identity, lease, probe_id)
            if estimate_record_context(row) != context:
                raise SourceProbeUnavailable()
            try:
                async with asyncio.timeout(5):
                    payload = await self._decryptor.decrypt(
                        CredentialEnvelope(
                            row.key_id,
                            row.wrapped_key,
                            row.nonce,
                            row.ciphertext,
                            row.envelope_version,
                        ),
                        context,
                    )
            except TimeoutError:
                raise SourceProbeObservationProtectionError() from None
            if payload.sql_sha256 != statement.sql_sha256:
                raise SourceProbeObservationProtectionError()
            await self._selection(session, identity, lease, probe_id)
            await AuditRepository(session, access).record(
                SourceProbeAction.ESTIMATE_READ, "allowed", probe_id
            )
            result = ReadSourceProbeEstimate(probe_id, row.retain_until, payload)
        return result
