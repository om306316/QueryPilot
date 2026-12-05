from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_engine.providers.contracts import ProviderFailureCode
from backend.app.models.model_attempts import ModelAttempt, ModelAttemptObservation
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease, JobStatus, StaleJobLease
from backend.app.security.authorization import TenantAccess, VerifiedIdentity
from backend.app.security.model_attempts import (
    ModelAccountingConflict,
    ModelAttemptAction,
    ModelAttemptSpec,
    ModelAttemptUnavailable,
    ModelBudgetBlocked,
    ModelBudgetReason,
    ModelObservation,
    ModelReservation,
    ModelUsageSnapshot,
)
from backend.app.services.analysis_jobs import (
    database_clock,
    load_owned_job,
    load_owned_request,
    require_current_request,
)
from backend.app.services.analysis_questions import load_question_owner


def _reservation(attempt: ModelAttempt) -> ModelReservation:
    return ModelReservation(attempt.id, attempt.job_id, attempt.number, attempt.created_at)


def _observation(row: ModelAttemptObservation) -> ModelObservation:
    return ModelObservation.model_validate(
        {
            "outcome": row.outcome,
            "failure_code": ProviderFailureCode(row.failure_code)
            if row.failure_code is not None
            else None,
            "input_tokens": row.input_tokens,
            "output_tokens": row.output_tokens,
        },
        strict=True,
    )


async def load_model_usage(
    session: AsyncSession, access: TenantAccess, job_id: UUID
) -> ModelUsageSnapshot:
    attempts = list(
        await session.scalars(
            select(ModelAttempt).where(
                ModelAttempt.job_id == job_id,
                ModelAttempt.organization_id == access.organization_id,
                ModelAttempt.creator_membership_id == access.membership_id,
            )
        )
    )
    rows = list(
        await session.scalars(
            select(ModelAttemptObservation).where(
                ModelAttemptObservation.attempt_id.in_(attempt.id for attempt in attempts),
                ModelAttemptObservation.organization_id == access.organization_id,
                ModelAttemptObservation.creator_membership_id == access.membership_id,
                ModelAttemptObservation.input_tokens.is_not(None),
            )
        )
    )
    inputs = sum(row.input_tokens for row in rows if row.input_tokens is not None)
    outputs = sum(row.output_tokens for row in rows if row.output_tokens is not None)
    return ModelUsageSnapshot(len(attempts), inputs, outputs, len(rows) == len(attempts))


async def load_model_attempt(
    session: AsyncSession, access: TenantAccess, attempt_id: UUID
) -> ModelAttempt:
    attempt = await session.scalar(
        select(ModelAttempt).where(
            ModelAttempt.id == attempt_id,
            ModelAttempt.organization_id == access.organization_id,
            ModelAttempt.creator_membership_id == access.membership_id,
        )
    )
    if attempt is None:
        raise ModelAttemptUnavailable()
    return attempt


class ModelAttemptLedger:
    """Bounded accounting only; reservations are never provider-dispatch approvals."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def reserve(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        attempt_id: UUID,
        spec: ModelAttemptSpec,
    ) -> ModelReservation:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            job = await load_owned_job(session, access, lease.job_id)
            require_current_request(
                await load_owned_request(session, access, job.id), access, identity
            )
            now = await database_clock(session)
            if (
                job.status != JobStatus.RUNNING
                or job.lease_token != lease.token
                or job.lease_expires_at is None
                or job.lease_expires_at <= now
                or job.deadline_at <= now
            ):
                raise StaleJobLease()
            existing = await session.scalar(
                select(ModelAttempt).where(
                    ModelAttempt.id == attempt_id,
                    ModelAttempt.organization_id == access.organization_id,
                    ModelAttempt.creator_membership_id == access.membership_id,
                )
            )
            if existing is not None:
                if (
                    existing.job_id != job.id
                    or existing.lease_token != lease.token
                    or existing.provider != spec.provider
                    or existing.model_reference != spec.model_reference
                    or existing.requested_output_tokens != spec.requested_output_tokens
                ):
                    raise ModelAccountingConflict()
                return _reservation(existing)
            usage = await load_model_usage(session, access, job.id)
            if usage.reserved_calls >= job.max_model_calls:
                raise ModelBudgetBlocked(ModelBudgetReason.CALL_LIMIT)
            if not usage.fully_observed:
                raise ModelBudgetBlocked(ModelBudgetReason.USAGE_UNKNOWN)
            if usage.known_input_tokens + usage.known_output_tokens >= job.max_reported_tokens:
                raise ModelBudgetBlocked(ModelBudgetReason.TOKEN_LIMIT)
            attempt = ModelAttempt(
                id=attempt_id,
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                job_id=job.id,
                lease_token=lease.token,
                number=usage.reserved_calls + 1,
                provider=spec.provider.value,
                model_reference=spec.model_reference,
                requested_output_tokens=spec.requested_output_tokens,
                created_at=now,
            )
            session.add(attempt)
            await session.flush()
            await AuditRepository(session, access).record(
                ModelAttemptAction.RESERVED, "allowed", attempt.id
            )
            return _reservation(attempt)

    async def observe(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        attempt_id: UUID,
        observation: ModelObservation,
    ) -> UUID:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            job = await load_owned_job(session, access, lease.job_id)
            attempt = await load_model_attempt(session, access, attempt_id)
            if (
                job.lease_token != lease.token
                or attempt.lease_token != lease.token
                or attempt.job_id != job.id
            ):
                raise StaleJobLease()
            if (
                observation.output_tokens is not None
                and observation.output_tokens > attempt.requested_output_tokens
            ):
                raise ModelAccountingConflict()
            previous = await session.scalar(
                select(ModelAttemptObservation)
                .where(
                    ModelAttemptObservation.attempt_id == attempt.id,
                    ModelAttemptObservation.organization_id == access.organization_id,
                    ModelAttemptObservation.creator_membership_id == access.membership_id,
                )
                .order_by(ModelAttemptObservation.slot.desc())
                .limit(1)
            )
            slot = 1
            if previous is not None:
                if _observation(previous) == observation:
                    return previous.id
                if (
                    previous.input_tokens is not None
                    or observation.input_tokens is None
                    or previous.outcome != observation.outcome
                    or previous.failure_code != observation.failure_code
                ):
                    raise ModelAccountingConflict()
                slot = 2
            record = ModelAttemptObservation(
                id=uuid4(),
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                attempt_id=attempt.id,
                slot=slot,
                outcome=observation.outcome,
                failure_code=observation.failure_code.value
                if observation.failure_code is not None
                else None,
                input_tokens=observation.input_tokens,
                output_tokens=observation.output_tokens,
                observed_at=await database_clock(session),
            )
            session.add(record)
            await session.flush()
            await AuditRepository(session, access).record(
                ModelAttemptAction.OBSERVED, "allowed", attempt.id
            )
            return record.id

    async def usage(self, identity: VerifiedIdentity, job_id: UUID) -> ModelUsageSnapshot:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            await load_owned_job(session, access, job_id)
            return await load_model_usage(session, access, job_id)
