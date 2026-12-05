from dataclasses import dataclass, field
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_engine.sql.explain import EstimateDisposition, EstimatePolicy, ExplainAssessment
from backend.app.models import SourceProbeDriverObservation
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import TenantAccess, VerifiedIdentity
from backend.app.security.source_probe_effects import SourceProbeAction, SourceProbeUnavailable
from backend.app.security.source_probe_observations import (
    SourceProbeObservationContext,
    SourceProbeObservationProtectionError,
)
from backend.app.services.source_probe_estimates import (
    SourceProbeEstimateReader,
    estimate_record_context,
)

CostStatus = Literal["requires_select_issuance", "requires_explicit_cost_approval", "hard_rejected"]


@dataclass(frozen=True)
class SourceProbeCostAssessment:
    id: UUID
    sql_sha256: str
    status: CostStatus
    assessment: ExplainAssessment = field(repr=False)


class SourceProbeCostReader:
    """Current driver-backed cost assessment, not durable approval or SELECT authority."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        estimates: SourceProbeEstimateReader,
        *,
        policy: EstimatePolicy | None = None,
    ) -> None:
        self._sessions, self._estimates = sessions, estimates
        self._policy = policy if policy is not None else EstimatePolicy()
        self._policy.__post_init__()

    async def _selection(
        self, session: AsyncSession, identity: VerifiedIdentity, lease: JobLease, probe_id: UUID
    ) -> tuple[TenantAccess, SourceProbeObservationContext]:
        access, estimate = await self._estimates._selection(session, identity, lease, probe_id)
        observation = await session.scalar(
            select(SourceProbeDriverObservation.id).where(
                SourceProbeDriverObservation.id == probe_id,
                SourceProbeDriverObservation.organization_id == estimate.organization_id,
                SourceProbeDriverObservation.creator_membership_id
                == estimate.creator_membership_id,
                SourceProbeDriverObservation.job_id == estimate.job_id,
                SourceProbeDriverObservation.lease_token == estimate.lease_token,
                SourceProbeDriverObservation.plan_id == estimate.plan_id,
                SourceProbeDriverObservation.source_id == estimate.source_id,
                SourceProbeDriverObservation.mapping_id == estimate.mapping_id,
                SourceProbeDriverObservation.credential_version_id
                == estimate.credential_version_id,
                SourceProbeDriverObservation.catalog_version_id == estimate.catalog_version_id,
                SourceProbeDriverObservation.statement_index == estimate.statement_index,
                SourceProbeDriverObservation.sql_sha256 == estimate.sql_sha256,
                SourceProbeDriverObservation.kind == "plain_explain",
                SourceProbeDriverObservation.created_at >= estimate.created_at,
                SourceProbeDriverObservation.expires_at <= estimate.expires_at,
            )
        )
        if observation is None:
            raise SourceProbeUnavailable()
        return access, estimate_record_context(estimate)

    async def read(
        self, identity: VerifiedIdentity, lease: JobLease, probe_id: UUID
    ) -> SourceProbeCostAssessment:
        async with self._sessions.begin() as session:
            _, context = await self._selection(session, identity, lease, probe_id)
        restored = await self._estimates.read(identity, lease, probe_id)
        assessment = restored.payload.assessment
        if assessment.policy != self._policy or restored.payload.sql_sha256 != context.sql_sha256:
            raise SourceProbeObservationProtectionError()
        status: CostStatus
        if assessment.disposition == EstimateDisposition.WITHIN_ESTIMATE:
            status = "requires_select_issuance"
        elif assessment.disposition == EstimateDisposition.REVIEW:
            status = "requires_explicit_cost_approval"
        elif assessment.disposition == EstimateDisposition.REJECTED:
            status = "hard_rejected"
        else:
            raise SourceProbeObservationProtectionError()
        async with self._sessions.begin() as session:
            access, current = await self._selection(session, identity, lease, probe_id)
            if current != context:
                raise SourceProbeUnavailable()
            await AuditRepository(session, access).record(
                SourceProbeAction.COST_ASSESSED, "allowed", probe_id
            )
            result = SourceProbeCostAssessment(probe_id, context.sql_sha256, status, assessment)
        return result
