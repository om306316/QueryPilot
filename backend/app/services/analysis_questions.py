import asyncio
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.connectors.credentials import CredentialEnvelope
from backend.app.models.analysis_questions import MAX_QUESTION_REQUESTS, AnalysisQuestion
from backend.app.models.system import utcnow
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_questions import (
    QuestionAction,
    QuestionCapacityExceeded,
    QuestionContext,
    QuestionDecryptor,
    QuestionEncryptor,
    QuestionPayload,
    QuestionProtectionError,
    QuestionUnavailable,
)
from backend.app.security.authorization import TenantAccess, VerifiedIdentity
from backend.app.security.tenant_scope import load_tenant_access, lock_tenant_organization


@dataclass(frozen=True)
class QuestionReceipt:
    id: UUID
    created_at: datetime


async def load_question_owner(session: AsyncSession, identity: VerifiedIdentity) -> TenantAccess:
    if any(
        value is not None
        for value in (
            identity.credential_permissions,
            identity.credential_id,
            identity.credential_revision,
        )
    ):
        raise QuestionUnavailable()
    await lock_tenant_organization(session, identity.organization_id)
    access = await load_tenant_access(session, identity)
    await session.execute(
        text("SELECT set_config('querypilot.question_owner_id', :membership_id, true)"),
        {"membership_id": str(access.membership_id)},
    )
    return access


class QuestionWriter:
    """Internal immutable input storage; wrap-only, with no model or source access."""

    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], encryptor: QuestionEncryptor
    ) -> None:
        self._sessions = sessions
        self._encryptor = encryptor

    async def create(self, identity: VerifiedIdentity, payload: QuestionPayload) -> QuestionReceipt:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            last_slot = await session.scalar(
                select(func.max(AnalysisQuestion.slot)).where(
                    AnalysisQuestion.organization_id == access.organization_id,
                    AnalysisQuestion.creator_membership_id == access.membership_id,
                )
            )
            slot = (last_slot if last_slot is not None else 0) + 1
            if slot > MAX_QUESTION_REQUESTS:
                raise QuestionCapacityExceeded()
            question_id, created_at = uuid4(), utcnow()
            context = QuestionContext(
                access.organization_id, access.membership_id, question_id, created_at
            )
            try:
                async with asyncio.timeout(5):
                    envelope = await self._encryptor.encrypt(payload, context)
            except TimeoutError:
                raise QuestionProtectionError() from None
            session.add(
                AnalysisQuestion(
                    id=question_id,
                    organization_id=access.organization_id,
                    creator_membership_id=access.membership_id,
                    slot=slot,
                    key_id=envelope.key_id,
                    envelope_version=envelope.version,
                    wrapped_key=envelope.wrapped_key,
                    nonce=envelope.nonce,
                    ciphertext=envelope.ciphertext,
                    created_at=created_at,
                )
            )
            await session.flush()
            await AuditRepository(session, access).record(
                QuestionAction.CREATED, "allowed", question_id
            )
            return QuestionReceipt(question_id, created_at)


class QuestionReader:
    """Separate internal unwrap capability; plaintext returns only after committed audit."""

    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], decryptor: QuestionDecryptor
    ) -> None:
        self._sessions = sessions
        self._decryptor = decryptor

    async def read(self, identity: VerifiedIdentity, question_id: UUID) -> QuestionPayload:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            question = await session.scalar(
                select(AnalysisQuestion).where(
                    AnalysisQuestion.id == question_id,
                    AnalysisQuestion.organization_id == access.organization_id,
                    AnalysisQuestion.creator_membership_id == access.membership_id,
                )
            )
            if question is None:
                raise QuestionUnavailable()
            context = QuestionContext(
                access.organization_id, access.membership_id, question.id, question.created_at
            )
            envelope = CredentialEnvelope(
                question.key_id,
                question.wrapped_key,
                question.nonce,
                question.ciphertext,
                question.envelope_version,
            )
            try:
                async with asyncio.timeout(5):
                    payload = await self._decryptor.decrypt(envelope, context)
            except TimeoutError:
                raise QuestionProtectionError() from None
            await AuditRepository(session, access).record(
                QuestionAction.READ, "allowed", question.id
            )
            return payload
