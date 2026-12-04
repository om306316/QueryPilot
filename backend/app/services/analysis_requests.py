from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models.analysis_questions import AnalysisQuestion
from backend.app.models.analysis_requests import AnalysisRequest
from backend.app.models.system import utcnow
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_questions import QuestionAction, QuestionUnavailable
from backend.app.security.authorization import VerifiedIdentity
from backend.app.services.analysis_questions import load_question_owner


@dataclass(frozen=True)
class AnalysisRequestReceipt:
    id: UUID
    question_id: UUID
    created_at: datetime


class AnalysisRequestRegistry:
    """Immutable registration only; no unwrap, delivery or execution capability."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def register(
        self, identity: VerifiedIdentity, question_id: UUID
    ) -> AnalysisRequestReceipt:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            question = await session.scalar(
                select(AnalysisQuestion.id).where(
                    AnalysisQuestion.id == question_id,
                    AnalysisQuestion.organization_id == access.organization_id,
                    AnalysisQuestion.creator_membership_id == access.membership_id,
                )
            )
            if question is None:
                raise QuestionUnavailable()
            request = await session.scalar(
                select(AnalysisRequest).where(
                    AnalysisRequest.question_id == question_id,
                    AnalysisRequest.organization_id == access.organization_id,
                    AnalysisRequest.creator_membership_id == access.membership_id,
                )
            )
            if request is None:
                request = AnalysisRequest(
                    id=uuid4(),
                    organization_id=access.organization_id,
                    creator_membership_id=access.membership_id,
                    question_id=question_id,
                    user_revision=identity.auth_revision,
                    membership_revision=access.membership_revision,
                    created_at=utcnow(),
                )
                session.add(request)
                await session.flush()
                await AuditRepository(session, access).record(
                    QuestionAction.REQUEST_REGISTERED, "allowed", request.id
                )
            return AnalysisRequestReceipt(request.id, question_id, request.created_at)
