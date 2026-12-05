from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models import SourceCostAuthorization, SourceSelectIssuedEffect
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import TenantAccess, VerifiedIdentity
from backend.app.security.source_probe_effects import SourceProbeAction, SourceProbeUnavailable
from backend.app.security.source_probe_observations import SourceProbeObservationContext
from backend.app.services.metric_plan_records import MetricPlanReader, _live_job
from backend.app.services.query_reservations import mapped_statement_admission
from backend.app.services.source_probe_costs import SourceProbeCostReader
from backend.app.services.source_row_mapping import SourceMappingReader


class SourceSelectAlreadyIssued(Exception):
    def __init__(self) -> None:
        super().__init__("Source SELECT intent was already issued.")


@dataclass(frozen=True)
class SourceSelectReceipt:
    id: UUID
    expires_at: datetime
    status: Literal["issued_unknown"] = "issued_unknown"
    kind: Literal["select"] = "select"


async def current_cost_authorization(
    session: AsyncSession,
    identity: VerifiedIdentity,
    lease: JobLease,
    probe_id: UUID,
    costs: SourceProbeCostReader,
) -> tuple[TenantAccess, SourceProbeObservationContext, SourceCostAuthorization]:
    access, context = await costs._selection(session, identity, lease, probe_id)
    _, now, _ = await _live_job(session, identity, lease)
    cost = await session.scalar(
        select(SourceCostAuthorization).where(
            SourceCostAuthorization.id == probe_id,
            SourceCostAuthorization.organization_id == access.organization_id,
            SourceCostAuthorization.creator_membership_id == access.membership_id,
            SourceCostAuthorization.job_id == lease.job_id,
            SourceCostAuthorization.lease_token == lease.token,
            SourceCostAuthorization.plan_id == context.plan_id,
            SourceCostAuthorization.source_id == context.source_id,
            SourceCostAuthorization.mapping_id == context.mapping_id,
            SourceCostAuthorization.catalog_version_id == context.catalog_version_id,
            SourceCostAuthorization.credential_version_id == context.credential_version_id,
            SourceCostAuthorization.statement_index == context.statement_index,
            SourceCostAuthorization.sql_sha256 == context.sql_sha256,
            SourceCostAuthorization.expires_at > now,
        )
    )
    if cost is None:
        raise SourceProbeUnavailable()
    return access, context, cost


class SourceSelectEffectLedger:
    """One immutable SELECT intent per cost authorization, without source dispatch."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        costs: SourceProbeCostReader,
        plans: MetricPlanReader,
        mappings: SourceMappingReader,
    ) -> None:
        self._sessions, self._costs, self._plans, self._mappings = sessions, costs, plans, mappings

    async def _selection(
        self, session: AsyncSession, identity: VerifiedIdentity, lease: JobLease, probe_id: UUID
    ) -> tuple[TenantAccess, SourceProbeObservationContext, SourceCostAuthorization]:
        access, context, cost = await current_cost_authorization(
            session, identity, lease, probe_id, self._costs
        )
        if (
            await session.scalar(
                select(SourceSelectIssuedEffect.id).where(
                    SourceSelectIssuedEffect.id == probe_id,
                    SourceSelectIssuedEffect.organization_id == access.organization_id,
                    SourceSelectIssuedEffect.creator_membership_id == access.membership_id,
                )
            )
            is not None
        ):
            raise SourceSelectAlreadyIssued()
        return access, context, cost

    async def mark_issued(
        self, identity: VerifiedIdentity, lease: JobLease, probe_id: UUID
    ) -> SourceSelectReceipt:
        async with self._sessions.begin() as session:
            _, context, cost = await self._selection(session, identity, lease, probe_id)
            selection = (cost.mode, cost.explain_sha256, cost.envelope_sha256, cost.expires_at)
        observed = await self._costs.read(identity, lease, probe_id)
        mode, explain_hash, envelope_hash, cost_deadline = selection
        if (
            mode not in ("within_estimate", "explicit_review")
            or observed.assessment.explain_sha256 != explain_hash
            or (mode == "within_estimate" and observed.status != "requires_select_issuance")
            or (mode == "explicit_review" and observed.status != "requires_explicit_cost_approval")
        ):
            raise SourceProbeUnavailable()
        plan = await self._plans.read(identity, lease)
        index = context.statement_index
        if (
            index >= len(plan.queries)
            or plan.source_id != context.source_id
            or plan.column_policy.catalog_version_id != context.catalog_version_id
            or plan.source_fence.credential_version_id != context.credential_version_id
        ):
            raise SourceProbeUnavailable()
        statement = plan.queries[index]
        if statement.sql_sha256 != context.sql_sha256:
            raise SourceProbeUnavailable()
        scope = await self._mappings.resolve(
            identity,
            context.source_id,
            context.mapping_id,
            expected_catalog_version_id=context.catalog_version_id,
            expected_credential_version_id=context.credential_version_id,
        )
        admission, _ = mapped_statement_admission(statement, scope)
        async with self._sessions.begin() as session:
            access, current, cost = await self._selection(session, identity, lease, probe_id)
            if current != context or selection != (
                cost.mode,
                cost.explain_sha256,
                cost.envelope_sha256,
                cost.expires_at,
            ):
                raise SourceProbeUnavailable()
            _, now, deadline = await _live_job(session, identity, lease)
            expires = min(now + timedelta(seconds=10), deadline, cost_deadline)
            if expires <= now:
                raise SourceProbeUnavailable()
            session.add(
                SourceSelectIssuedEffect(
                    id=probe_id,
                    organization_id=access.organization_id,
                    creator_membership_id=access.membership_id,
                    job_id=lease.job_id,
                    lease_token=lease.token,
                    plan_id=context.plan_id,
                    source_id=context.source_id,
                    mapping_id=context.mapping_id,
                    catalog_version_id=context.catalog_version_id,
                    credential_version_id=context.credential_version_id,
                    statement_index=index,
                    row_limit=admission.row_limit,
                    sql_sha256=admission.sql_sha256,
                    explain_sha256=explain_hash,
                    envelope_sha256=envelope_hash,
                    mode=mode,
                    kind="select",
                    created_at=now,
                    expires_at=expires,
                )
            )
            await session.flush()
            await AuditRepository(session, access).record(
                SourceProbeAction.SELECT_ISSUED, "allowed", probe_id
            )
            return SourceSelectReceipt(probe_id, expires)
