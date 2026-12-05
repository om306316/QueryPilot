import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models import MetricPlanRecord, SourceCostAuthorization, SourceProbeEstimateRecord
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import (
    Permission,
    TenantAccess,
    VerifiedIdentity,
    require_permission,
)
from backend.app.security.source_probe_effects import SourceProbeAction, SourceProbeUnavailable
from backend.app.security.source_probe_observations import SourceProbeObservationContext
from backend.app.services.metric_plan_records import _live_job
from backend.app.services.source_probe_costs import SourceProbeCostReader


class SourceCostAlreadyAuthorized(Exception):
    def __init__(self) -> None:
        super().__init__("Source cost was already authorized.")


@dataclass(frozen=True)
class SourceCostReceipt:
    id: UUID
    expires_at: datetime
    status: str = "requires_separate_select_issuance"


class SourceCostAuthorizationWriter:
    """Bounded cost consent only; never issue SELECT or revive the probe."""

    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], costs: SourceProbeCostReader
    ) -> None:
        self._sessions, self._costs = sessions, costs

    async def _available(
        self, session: AsyncSession, identity: VerifiedIdentity, lease: JobLease, probe_id: UUID
    ) -> tuple[TenantAccess, SourceProbeObservationContext]:
        access, context = await self._costs._selection(session, identity, lease, probe_id)
        if (
            await session.scalar(
                select(SourceCostAuthorization.id).where(
                    SourceCostAuthorization.id == probe_id,
                    SourceCostAuthorization.organization_id == access.organization_id,
                    SourceCostAuthorization.creator_membership_id == access.membership_id,
                )
            )
            is not None
        ):
            raise SourceCostAlreadyAuthorized()
        return access, context

    async def authorize(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        probe_id: UUID,
        *,
        expected_sql_sha256: str,
        expected_explain_sha256: str,
        review_approved: bool = False,
    ) -> SourceCostReceipt:
        if type(review_approved) is not bool:
            raise SourceProbeUnavailable()
        async with self._sessions.begin() as session:
            _, context = await self._available(session, identity, lease, probe_id)
        cost = await self._costs.read(identity, lease, probe_id)
        if (
            cost.sql_sha256 != expected_sql_sha256
            or cost.assessment.explain_sha256 != expected_explain_sha256
            or cost.status == "hard_rejected"
        ):
            raise SourceProbeUnavailable()
        if cost.status == "requires_explicit_cost_approval" and not review_approved:
            raise SourceProbeUnavailable()
        if cost.status == "requires_explicit_cost_approval":
            mode = "explicit_review"
        elif cost.status == "requires_select_issuance":
            mode = "within_estimate"
        else:
            raise SourceProbeUnavailable()
        async with self._sessions.begin() as session:
            access, current = await self._available(session, identity, lease, probe_id)
            if current != context:
                raise SourceProbeUnavailable()
            if mode == "explicit_review":
                require_permission(access, Permission.MANAGE_SOURCES)
            _, now, deadline = await _live_job(session, identity, lease)
            plan_expiry = await session.scalar(
                select(MetricPlanRecord.expires_at).where(
                    MetricPlanRecord.id == context.plan_id,
                    MetricPlanRecord.organization_id == access.organization_id,
                    MetricPlanRecord.creator_membership_id == access.membership_id,
                )
            )
            estimate = await session.scalar(
                select(SourceProbeEstimateRecord.ciphertext).where(
                    SourceProbeEstimateRecord.id == probe_id,
                    SourceProbeEstimateRecord.organization_id == access.organization_id,
                    SourceProbeEstimateRecord.creator_membership_id == access.membership_id,
                )
            )
            if plan_expiry is None or estimate is None:
                raise SourceProbeUnavailable()
            expires = min(now + timedelta(minutes=1), deadline, plan_expiry, context.expires_at)
            if expires <= now:
                raise SourceProbeUnavailable()
            session.add(
                SourceCostAuthorization(
                    id=probe_id,
                    organization_id=access.organization_id,
                    creator_membership_id=access.membership_id,
                    job_id=lease.job_id,
                    lease_token=lease.token,
                    plan_id=context.plan_id,
                    source_id=context.source_id,
                    mapping_id=context.mapping_id,
                    credential_version_id=context.credential_version_id,
                    catalog_version_id=context.catalog_version_id,
                    statement_index=context.statement_index,
                    sql_sha256=cost.sql_sha256,
                    explain_sha256=cost.assessment.explain_sha256,
                    envelope_sha256=hashlib.sha256(estimate).hexdigest(),
                    mode=mode,
                    created_at=now,
                    expires_at=expires,
                )
            )
            await session.flush()
            await AuditRepository(session, access).record(
                SourceProbeAction.COST_AUTHORIZED, "allowed", probe_id
            )
            return SourceCostReceipt(probe_id, expires)
