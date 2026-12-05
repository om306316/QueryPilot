from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_engine.intake.contracts import IntakeStatus
from backend.app.models import MetricModelConsent
from backend.app.security.analysis_jobs import JobLease, JobStatus, StaleJobLease
from backend.app.security.analysis_outcomes import OutcomeUnavailable
from backend.app.security.authorization import VerifiedIdentity
from backend.app.services.analysis_jobs import (
    database_clock,
    load_owned_job,
    load_owned_request,
    require_current_request,
)
from backend.app.services.analysis_outcomes import IntakeCheckpointReader
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.metric_plans import MetricPlanningService, MetricQueryPlan


class CandidateMetricPlanner:
    """Owned encrypted candidate to fresh SQL admission, never execution authority."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        outcomes: IntakeCheckpointReader,
        plans: MetricPlanningService,
    ) -> None:
        self._sessions, self._outcomes, self._plans = sessions, outcomes, plans

    async def _selection(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
    ) -> tuple[UUID, str, UUID]:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            request = await load_owned_request(session, access, lease.job_id)
            require_current_request(request, access, identity)
            job = await load_owned_job(session, access, lease.job_id)
            now = await database_clock(session)
            if (
                job.status != JobStatus.RUNNING
                or job.lease_token != lease.token
                or job.lease_expires_at is None
                or min(job.lease_expires_at, job.deadline_at, lease.expires_at) <= now
            ):
                raise StaleJobLease()
            binding = await session.scalar(
                select(MetricModelConsent).where(
                    MetricModelConsent.organization_id == access.organization_id,
                    MetricModelConsent.creator_membership_id == access.membership_id,
                    MetricModelConsent.request_id == job.id,
                )
            )
            if binding is None:
                raise OutcomeUnavailable()
            # Historical egress consent identifies the source; it never grants query access.
            return binding.source_id, binding.metric_key, binding.metric_version_id

    async def plan(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        *,
        max_rows: int = 1000,
    ) -> MetricQueryPlan:
        selection = await self._selection(identity, lease)
        outcome = (await self._outcomes.read(identity, lease.job_id)).outcome
        if outcome.status != IntakeStatus.CANDIDATE or outcome.candidate is None:
            raise OutcomeUnavailable()
        source, key, version = selection
        plan = await self._plans.plan_candidate(
            identity,
            source,
            key,
            expected_metric_version_id=version,
            candidate=outcome.candidate,
            max_rows=max_rows,
        )
        if await self._selection(identity, lease) != selection:
            raise OutcomeUnavailable()
        return plan
