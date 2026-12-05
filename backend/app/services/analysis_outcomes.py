import asyncio
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_engine.intake.contracts import IntakeStatus
from backend.app.connectors.credentials import CredentialEnvelope
from backend.app.models.analysis_outcomes import IntakeCheckpoint
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease, JobStatus, StaleJobLease
from backend.app.security.analysis_outcomes import (
    IntakeOutcomePayload,
    OutcomeAccountingConflict,
    OutcomeAction,
    OutcomeAlreadyStored,
    OutcomeContext,
    OutcomeDecryptor,
    OutcomeEncryptor,
    OutcomeProtectionError,
    OutcomeStopConflict,
    OutcomeUnavailable,
)
from backend.app.security.authorization import VerifiedIdentity
from backend.app.services.analysis_jobs import (
    database_clock,
    load_owned_job,
    load_owned_request,
    require_current_request,
    stop_intake_in_transaction,
)
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.model_attempts import load_model_usage


@dataclass(frozen=True)
class IntakeReceipt:
    id: UUID
    created_at: datetime


def _context(row: IntakeCheckpoint) -> OutcomeContext:
    return OutcomeContext(
        row.organization_id,
        row.creator_membership_id,
        row.job_id,
        row.lease_token,
        row.id,
        row.created_at,
    )


class IntakeCheckpointWriter:
    """Wrap-only checkpoint persistence, never analytical job completion."""

    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], encryptor: OutcomeEncryptor
    ) -> None:
        self._sessions, self._encryptor = sessions, encryptor

    async def create(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        payload: IntakeOutcomePayload,
        *,
        stop_intake: bool = False,
    ) -> IntakeReceipt:
        if stop_intake and payload.outcome.status == IntakeStatus.CANDIDATE:
            raise OutcomeStopConflict()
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
            if (
                await session.scalar(
                    select(IntakeCheckpoint.id).where(
                        IntakeCheckpoint.job_id == job.id,
                        IntakeCheckpoint.organization_id == access.organization_id,
                        IntakeCheckpoint.creator_membership_id == access.membership_id,
                    )
                )
                is not None
            ):
                raise OutcomeAlreadyStored()
            usage = await load_model_usage(session, access, job.id)
            outcome = payload.outcome
            if (
                outcome.calls != usage.reserved_calls
                or outcome.usage.known_input_tokens != usage.known_input_tokens
                or outcome.usage.known_output_tokens != usage.known_output_tokens
                or outcome.usage.fully_observed != usage.fully_observed
            ):
                raise OutcomeAccountingConflict()
            row = IntakeCheckpoint(
                id=uuid4(),
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                job_id=job.id,
                lease_token=lease.token,
                status=outcome.status.value,
                model_calls=usage.reserved_calls,
                known_input_tokens=usage.known_input_tokens,
                known_output_tokens=usage.known_output_tokens,
                fully_observed=usage.fully_observed,
                created_at=now,
            )
            try:
                async with asyncio.timeout(5):
                    envelope = await self._encryptor.encrypt(payload, _context(row))
            except TimeoutError:
                raise OutcomeProtectionError() from None
            row.key_id, row.envelope_version = envelope.key_id, envelope.version
            row.wrapped_key, row.nonce, row.ciphertext = (
                envelope.wrapped_key,
                envelope.nonce,
                envelope.ciphertext,
            )
            session.add(row)
            await session.flush()
            await AuditRepository(session, access).record(OutcomeAction.STORED, "allowed", row.id)
            if stop_intake:
                await stop_intake_in_transaction(session, access, job, lease)
            return IntakeReceipt(row.id, row.created_at)


class IntakeCheckpointReader:
    """Unwrap only after live owner authorization; return only after audit commit."""

    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], decryptor: OutcomeDecryptor
    ) -> None:
        self._sessions, self._decryptor = sessions, decryptor

    async def read(self, identity: VerifiedIdentity, job_id: UUID) -> IntakeOutcomePayload:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            row = await session.scalar(
                select(IntakeCheckpoint).where(
                    IntakeCheckpoint.job_id == job_id,
                    IntakeCheckpoint.organization_id == access.organization_id,
                    IntakeCheckpoint.creator_membership_id == access.membership_id,
                )
            )
            if row is None:
                raise OutcomeUnavailable()
            envelope = CredentialEnvelope(
                row.key_id, row.wrapped_key, row.nonce, row.ciphertext, row.envelope_version
            )
            try:
                async with asyncio.timeout(5):
                    payload = await self._decryptor.decrypt(envelope, _context(row))
            except TimeoutError:
                raise OutcomeProtectionError() from None
            outcome = payload.outcome
            if (
                outcome.status != row.status
                or outcome.calls != row.model_calls
                or outcome.usage.known_input_tokens != row.known_input_tokens
                or outcome.usage.known_output_tokens != row.known_output_tokens
                or outcome.usage.fully_observed != row.fully_observed
            ):
                raise OutcomeProtectionError()
            await AuditRepository(session, access).record(OutcomeAction.READ, "allowed", row.id)
            return payload
