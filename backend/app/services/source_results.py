import asyncio
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.connectors.postgres_query_reader import SourceQueryResult
from backend.app.models import (
    SourceResultRecord,
    SourceSelectCredentialResolution,
    SourceSelectIssuedEffect,
)
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import TenantAccess, VerifiedIdentity
from backend.app.security.source_probe_effects import SourceProbeAction, SourceProbeUnavailable
from backend.app.security.source_probe_observations import SourceProbeObservationContext
from backend.app.security.source_results import (
    SourceResultContext,
    SourceResultEncryptor,
    SourceResultProtectionError,
)
from backend.app.services.analysis_jobs import database_clock
from backend.app.services.metric_plan_records import MetricPlanReader
from backend.app.services.query_reservations import mapped_statement_admission
from backend.app.services.source_probe_costs import SourceProbeCostReader
from backend.app.services.source_row_mapping import SourceMappingReader
from backend.app.services.source_select_credentials import current_select_effect


class SourceResultAlreadyStaged(Exception):
    def __init__(self) -> None:
        super().__init__("Source result was already staged.")


@dataclass(frozen=True)
class SourceResultStageReceipt:
    id: UUID
    retain_until: datetime
    status: Literal["staged_unverified"] = "staged_unverified"


class SourceResultWriter:
    """One immutable encrypted result; never an assertion of source execution."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        costs: SourceProbeCostReader,
        plans: MetricPlanReader,
        mappings: SourceMappingReader,
        encryptor: SourceResultEncryptor,
    ) -> None:
        self._sessions, self._costs, self._plans, self._mappings, self._encryptor = (
            sessions,
            costs,
            plans,
            mappings,
            encryptor,
        )

    async def _selection(
        self, session: AsyncSession, identity: VerifiedIdentity, lease: JobLease, select_id: UUID
    ) -> tuple[TenantAccess, SourceProbeObservationContext, SourceSelectIssuedEffect]:
        access, context, effect = await current_select_effect(
            session, identity, lease, select_id, self._costs
        )
        resolved = await session.scalar(
            select(SourceSelectCredentialResolution.id).where(
                SourceSelectCredentialResolution.id == select_id,
                SourceSelectCredentialResolution.organization_id == access.organization_id,
                SourceSelectCredentialResolution.creator_membership_id == access.membership_id,
                SourceSelectCredentialResolution.job_id == lease.job_id,
                SourceSelectCredentialResolution.lease_token == lease.token,
                SourceSelectCredentialResolution.credential_version_id
                == effect.credential_version_id,
                SourceSelectCredentialResolution.sql_sha256 == effect.sql_sha256,
                SourceSelectCredentialResolution.row_limit == effect.row_limit,
                SourceSelectCredentialResolution.expires_at == effect.expires_at,
            )
        )
        if resolved is None:
            raise SourceProbeUnavailable()
        if (
            await session.scalar(
                select(SourceResultRecord.id).where(
                    SourceResultRecord.id == select_id,
                    SourceResultRecord.organization_id == access.organization_id,
                    SourceResultRecord.creator_membership_id == access.membership_id,
                )
            )
            is not None
        ):
            raise SourceResultAlreadyStaged()
        return access, context, effect

    async def create(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        select_id: UUID,
        result: SourceQueryResult,
    ) -> SourceResultStageReceipt:
        async with self._sessions.begin() as session:
            _, context, effect = await self._selection(session, identity, lease, select_id)
            pins = (
                context,
                effect.row_limit,
                effect.explain_sha256,
                effect.envelope_sha256,
                effect.mode,
                effect.expires_at,
            )
        _, row_limit, explain_hash, _, mode, deadline = pins
        policy = self._costs._policy
        observed = await self._costs.read(identity, lease, select_id)
        if (
            mode not in ("within_estimate", "explicit_review")
            or observed.assessment.explain_sha256 != explain_hash
            or result.estimate.policy != policy
            or (mode == "within_estimate" and observed.status != "requires_select_issuance")
            or (mode == "explicit_review" and observed.status != "requires_explicit_cost_approval")
            or result.estimate.estimate.total_cost > observed.assessment.estimate.total_cost
            or result.estimate.estimate.max_node_rows > observed.assessment.estimate.max_node_rows
            or result.estimate.estimate.max_row_volume_bytes
            > observed.assessment.estimate.max_row_volume_bytes
        ):
            raise SourceProbeUnavailable()
        payload = await self._plans.read(identity, lease)
        index = context.statement_index
        if (
            index >= len(payload.queries)
            or payload.source_id != context.source_id
            or payload.column_policy.catalog_version_id != context.catalog_version_id
            or payload.source_fence.credential_version_id != context.credential_version_id
        ):
            raise SourceProbeUnavailable()
        scope = await self._mappings.resolve(
            identity,
            context.source_id,
            context.mapping_id,
            expected_catalog_version_id=context.catalog_version_id,
            expected_credential_version_id=context.credential_version_id,
        )
        admission, _ = mapped_statement_admission(payload.queries[index], scope)
        if admission.sql_sha256 != context.sql_sha256 or admission.row_limit != row_limit:
            raise SourceProbeUnavailable()
        async with self._sessions.begin() as session:
            _, current, effect = await self._selection(session, identity, lease, select_id)
            if (
                pins
                != (
                    current,
                    effect.row_limit,
                    effect.explain_sha256,
                    effect.envelope_sha256,
                    effect.mode,
                    effect.expires_at,
                )
                or self._costs._policy != policy
            ):
                raise SourceProbeUnavailable()
            now = await database_clock(session)
            remaining = (deadline - now).total_seconds()
            if remaining < 0.05:
                raise SourceProbeUnavailable()
            result_context = SourceResultContext(
                replace(
                    context,
                    observation_id=select_id,
                    created_at=now,
                    expires_at=now + timedelta(hours=1),
                ),
                row_limit,
                result.estimate.explain_sha256,
                "explicit_review" if mode == "explicit_review" else "within_estimate",
            )
        try:
            async with asyncio.timeout(min(5, remaining)):
                envelope = await self._encryptor.encrypt(result, result_context)
        except TimeoutError:
            raise SourceResultProtectionError() from None
        async with self._sessions.begin() as session:
            access, current, effect = await self._selection(session, identity, lease, select_id)
            if (
                pins
                != (
                    current,
                    effect.row_limit,
                    effect.explain_sha256,
                    effect.envelope_sha256,
                    effect.mode,
                    effect.expires_at,
                )
                or self._costs._policy != policy
            ):
                raise SourceProbeUnavailable()
            if deadline <= await database_clock(session):
                raise SourceProbeUnavailable()
            session.add(
                SourceResultRecord(
                    id=select_id,
                    organization_id=access.organization_id,
                    creator_membership_id=access.membership_id,
                    job_id=lease.job_id,
                    lease_token=lease.token,
                    plan_id=context.plan_id,
                    source_id=context.source_id,
                    mapping_id=context.mapping_id,
                    credential_version_id=context.credential_version_id,
                    catalog_version_id=context.catalog_version_id,
                    statement_index=index,
                    row_limit=row_limit,
                    row_count=len(result.rows),
                    column_count=len(result.columns),
                    sql_sha256=context.sql_sha256,
                    explain_sha256=effect.explain_sha256,
                    envelope_sha256=effect.envelope_sha256,
                    result_explain_sha256=result.estimate.explain_sha256,
                    mode=mode,
                    kind="select",
                    created_at=result_context.execution.created_at,
                    expires_at=deadline,
                    retain_until=result_context.execution.expires_at,
                    key_id=envelope.key_id,
                    envelope_version=envelope.version,
                    wrapped_key=envelope.wrapped_key,
                    nonce=envelope.nonce,
                    ciphertext=envelope.ciphertext,
                )
            )
            await session.flush()
            await AuditRepository(session, access).record(
                SourceProbeAction.RESULT_STAGED, "allowed", select_id
            )
            return SourceResultStageReceipt(select_id, result_context.execution.expires_at)
