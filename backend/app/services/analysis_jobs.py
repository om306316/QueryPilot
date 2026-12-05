from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import DateTime, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models.analysis_jobs import AnalysisJob
from backend.app.models.analysis_requests import AnalysisRequest
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import (
    JobAction,
    JobLease,
    JobNotClaimable,
    JobPolicy,
    JobReason,
    JobSnapshot,
    JobStatus,
    JobUnavailable,
    StaleJobLease,
)
from backend.app.security.authorization import AccessDenied, TenantAccess, VerifiedIdentity
from backend.app.services.analysis_questions import load_question_owner


async def database_clock(session: AsyncSession) -> datetime:
    now: datetime | None = await session.scalar(
        select(func.clock_timestamp(type_=DateTime(timezone=True)))
    )
    if now is None:
        raise RuntimeError("Database clock is unavailable")
    return now


def _snapshot(job: AnalysisJob) -> JobSnapshot:
    return JobSnapshot(
        job.id,
        JobStatus(job.status),
        job.revision,
        job.created_at,
        job.deadline_at,
        job.lease_expires_at,
        job.finished_at,
        JobReason(job.reason) if job.reason is not None else None,
        job.max_model_calls,
        job.max_reported_tokens,
    )


async def load_owned_request(
    session: AsyncSession, access: TenantAccess, request_id: UUID
) -> AnalysisRequest:
    request = await session.scalar(
        select(AnalysisRequest).where(
            AnalysisRequest.id == request_id,
            AnalysisRequest.organization_id == access.organization_id,
            AnalysisRequest.creator_membership_id == access.membership_id,
        )
    )
    if request is None:
        raise JobUnavailable()
    return request


def require_current_request(
    request: AnalysisRequest, access: TenantAccess, identity: VerifiedIdentity
) -> None:
    if (
        request.user_revision != identity.auth_revision
        or request.membership_revision != access.membership_revision
    ):
        raise AccessDenied("Analysis request authorization is stale.")


async def load_owned_job(session: AsyncSession, access: TenantAccess, job_id: UUID) -> AnalysisJob:
    job = await session.scalar(
        select(AnalysisJob).where(
            AnalysisJob.id == job_id,
            AnalysisJob.organization_id == access.organization_id,
            AnalysisJob.creator_membership_id == access.membership_id,
        )
    )
    if job is None:
        raise JobUnavailable()
    return job


async def _advance(
    session: AsyncSession,
    access: TenantAccess,
    job: AnalysisJob,
    status: JobStatus,
    action: JobAction,
    now: datetime,
    *,
    reason: JobReason | None = None,
    claim: JobLease | None = None,
    live_token: UUID | None = None,
) -> AnalysisJob:
    statement = update(AnalysisJob).where(
        AnalysisJob.id == job.id,
        AnalysisJob.organization_id == access.organization_id,
        AnalysisJob.creator_membership_id == access.membership_id,
        AnalysisJob.revision == job.revision,
    )
    if claim is not None:
        statement = statement.where(AnalysisJob.deadline_at > func.clock_timestamp())
    if live_token is not None:
        statement = statement.where(
            AnalysisJob.lease_token == live_token,
            AnalysisJob.lease_expires_at > func.clock_timestamp(),
            AnalysisJob.deadline_at > func.clock_timestamp(),
        )
    changed = await session.scalar(
        statement.values(
            status=status.value,
            revision=job.revision + 1,
            lease_token=claim.token if claim is not None else job.lease_token,
            lease_expires_at=claim.expires_at if claim is not None else job.lease_expires_at,
            finished_at=now if reason is not None else None,
            reason=reason.value if reason is not None else None,
        )
        .returning(AnalysisJob)
        .execution_options(populate_existing=True, synchronize_session=False)
    )
    if changed is None:
        raise StaleJobLease()
    await AuditRepository(session, access).record(action, "allowed", job.id)
    return changed


async def _expire(
    session: AsyncSession, access: TenantAccess, job: AnalysisJob, now: datetime
) -> AnalysisJob:
    if job.status == JobStatus.QUEUED and job.deadline_at <= now:
        return await _advance(
            session,
            access,
            job,
            JobStatus.EXPIRED,
            JobAction.EXPIRED,
            now,
            reason=JobReason.JOB_DEADLINE,
        )
    if (
        job.status in (JobStatus.RUNNING, JobStatus.CANCEL_REQUESTED)
        and job.lease_expires_at is not None
        and job.lease_expires_at <= now
    ):
        return await _advance(
            session,
            access,
            job,
            JobStatus.UNCERTAIN,
            JobAction.UNCERTAIN,
            now,
            reason=JobReason.LEASE_EXPIRED,
        )
    return job


async def stop_intake_in_transaction(
    session: AsyncSession, access: TenantAccess, job: AnalysisJob, lease: JobLease
) -> None:
    if job.id != lease.job_id or job.status != JobStatus.RUNNING or job.lease_token != lease.token:
        raise StaleJobLease()
    await _advance(
        session,
        access,
        job,
        JobStatus.INTAKE_STOPPED,
        JobAction.INTAKE_STOPPED,
        await database_clock(session),
        reason=JobReason.INTAKE_BOUNDARY,
        live_token=lease.token,
    )


class AnalysisJobControl:
    """Control records only; a lease is not permission for any external effect."""

    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], policy: JobPolicy | None = None
    ) -> None:
        self._sessions = sessions
        self._policy = policy if policy is not None else JobPolicy()

    async def enqueue(self, identity: VerifiedIdentity, request_id: UUID) -> JobSnapshot:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            request = await load_owned_request(session, access, request_id)
            require_current_request(request, access, identity)
            job = await session.scalar(
                select(AnalysisJob).where(
                    AnalysisJob.id == request_id,
                    AnalysisJob.organization_id == access.organization_id,
                    AnalysisJob.creator_membership_id == access.membership_id,
                )
            )
            if job is None:
                now = await database_clock(session)
                job = AnalysisJob(
                    id=request_id,
                    organization_id=access.organization_id,
                    creator_membership_id=access.membership_id,
                    status=JobStatus.QUEUED,
                    revision=1,
                    created_at=now,
                    deadline_at=now + timedelta(seconds=self._policy.job_seconds),
                    max_model_calls=self._policy.max_model_calls,
                    max_reported_tokens=self._policy.max_reported_tokens,
                )
                session.add(job)
                await session.flush()
                await AuditRepository(session, access).record(JobAction.QUEUED, "allowed", job.id)
            return _snapshot(job)

    async def get(self, identity: VerifiedIdentity, job_id: UUID) -> JobSnapshot:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            return _snapshot(await load_owned_job(session, access, job_id))

    async def claim(self, identity: VerifiedIdentity, job_id: UUID) -> JobLease:
        lease = None
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            require_current_request(
                await load_owned_request(session, access, job_id), access, identity
            )
            job = await load_owned_job(session, access, job_id)
            now = await database_clock(session)
            job = await _expire(session, access, job, now)
            if job.status == JobStatus.QUEUED:
                lease = JobLease(
                    job.id,
                    uuid4(),
                    min(job.deadline_at, now + timedelta(seconds=self._policy.lease_seconds)),
                )
                await _advance(
                    session, access, job, JobStatus.RUNNING, JobAction.CLAIMED, now, claim=lease
                )
        if lease is None:
            raise JobNotClaimable()
        return lease

    async def cancel(self, identity: VerifiedIdentity, job_id: UUID) -> JobSnapshot:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            job = await load_owned_job(session, access, job_id)
            now = await database_clock(session)
            job = await _expire(session, access, job, now)
            if job.status == JobStatus.QUEUED:
                job = await _advance(
                    session,
                    access,
                    job,
                    JobStatus.CANCELLED,
                    JobAction.CANCELLED,
                    now,
                    reason=JobReason.OWNER_CANCELLED,
                )
            elif job.status == JobStatus.RUNNING:
                job = await _advance(
                    session,
                    access,
                    job,
                    JobStatus.CANCEL_REQUESTED,
                    JobAction.CANCEL_REQUESTED,
                    now,
                )
            return _snapshot(job)

    async def reconcile(self, identity: VerifiedIdentity, job_id: UUID) -> JobSnapshot:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            job = await load_owned_job(session, access, job_id)
            return _snapshot(await _expire(session, access, job, await database_clock(session)))

    async def acknowledge_cancel(self, identity: VerifiedIdentity, lease: JobLease) -> JobSnapshot:
        return await self._finish(identity, lease, cancelled=True)

    async def fail(self, identity: VerifiedIdentity, lease: JobLease) -> JobSnapshot:
        return await self._finish(identity, lease, cancelled=False)

    async def _finish(
        self, identity: VerifiedIdentity, lease: JobLease, *, cancelled: bool
    ) -> JobSnapshot:
        result = None
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            job = await load_owned_job(session, access, lease.job_id)
            now = await database_clock(session)
            job = await _expire(session, access, job, now)
            allowed = (
                (JobStatus.CANCEL_REQUESTED,)
                if cancelled
                else (JobStatus.RUNNING, JobStatus.CANCEL_REQUESTED)
            )
            if job.status in allowed and job.lease_token == lease.token:
                job = await _advance(
                    session,
                    access,
                    job,
                    JobStatus.CANCELLED if cancelled else JobStatus.FAILED,
                    JobAction.CANCELLED if cancelled else JobAction.FAILED,
                    now,
                    reason=JobReason.OWNER_CANCELLED if cancelled else JobReason.WORKER_FAILURE,
                    live_token=lease.token,
                )
                result = _snapshot(job)
        if result is None:
            raise StaleJobLease()
        return result
