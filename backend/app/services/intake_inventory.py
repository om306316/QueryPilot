from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models import AnalysisJob, AnalysisRequest
from backend.app.security.analysis_jobs import JobReason, JobSnapshot, JobStatus
from backend.app.security.analysis_questions import QuestionUnavailable
from backend.app.security.authorization import VerifiedIdentity
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.analysis_requests import AnalysisRequestReceipt


@dataclass(frozen=True)
class IntakeRequestSnapshot:
    request: AnalysisRequestReceipt
    job: JobSnapshot | None


class IntakeInventory:
    """Owned metadata observation only; no ciphertext, lease token, claim or dispatch."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def get(self, identity: VerifiedIdentity, request_id: UUID) -> IntakeRequestSnapshot:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            request = (
                await session.execute(
                    select(
                        AnalysisRequest.id, AnalysisRequest.question_id, AnalysisRequest.created_at
                    ).where(
                        AnalysisRequest.id == request_id,
                        AnalysisRequest.organization_id == access.organization_id,
                        AnalysisRequest.creator_membership_id == access.membership_id,
                    )
                )
            ).one_or_none()
            if request is None:
                raise QuestionUnavailable()
            job = (
                await session.execute(
                    select(
                        AnalysisJob.id,
                        AnalysisJob.status,
                        AnalysisJob.revision,
                        AnalysisJob.created_at,
                        AnalysisJob.deadline_at,
                        AnalysisJob.lease_expires_at,
                        AnalysisJob.finished_at,
                        AnalysisJob.reason,
                        AnalysisJob.max_model_calls,
                        AnalysisJob.max_reported_tokens,
                    ).where(
                        AnalysisJob.id == request_id,
                        AnalysisJob.organization_id == access.organization_id,
                        AnalysisJob.creator_membership_id == access.membership_id,
                    )
                )
            ).one_or_none()
            return IntakeRequestSnapshot(
                AnalysisRequestReceipt(request.id, request.question_id, request.created_at),
                JobSnapshot(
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
                if job is not None
                else None,
            )
