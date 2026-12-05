from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_engine.providers.settings import ModelProviderSettings
from backend.app.models.model_attempts import ModelAttemptObservation
from backend.app.models.model_effects import ModelIssuedEffect
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease, JobStatus, StaleJobLease
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.model_effects import (
    MetricModelEffectReceipt,
    ModelEffectAction,
    ModelEffectConflict,
    ModelEffectReceipt,
)
from backend.app.security.model_policy import ModelPolicyUnavailable
from backend.app.services.analysis_jobs import (
    database_clock,
    load_owned_job,
    load_owned_request,
    require_current_request,
)
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.metric_model_consent import load_metric_model_consent
from backend.app.services.model_attempts import load_model_attempt
from backend.app.services.model_policy import load_question_consent


class ModelEffectLedger:
    """One irreversible issued marker; no HTTP or question/key decryption."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def mark_issued(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        attempt_id: UUID,
        consent_id: UUID,
        settings: ModelProviderSettings,
        credential_version_id: UUID,
    ) -> ModelEffectReceipt:
        issued = await self._mark_issued(
            identity,
            lease,
            attempt_id,
            consent_id,
            settings,
            credential_version_id,
        )
        return ModelEffectReceipt(*issued)

    async def mark_metric_issued(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        attempt_id: UUID,
        consent_id: UUID,
        metric_consent_id: UUID,
        settings: ModelProviderSettings,
        credential_version_id: UUID,
    ) -> MetricModelEffectReceipt:
        if not isinstance(metric_consent_id, UUID):
            raise ModelPolicyUnavailable()
        issued = await self._mark_issued(
            identity,
            lease,
            attempt_id,
            consent_id,
            settings,
            credential_version_id,
            metric_consent_id=metric_consent_id,
        )
        return MetricModelEffectReceipt(*issued, metric_consent_id)

    async def _mark_issued(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        attempt_id: UUID,
        consent_id: UUID,
        settings: ModelProviderSettings,
        credential_version_id: UUID,
        *,
        metric_consent_id: UUID | None = None,
    ) -> tuple[UUID, datetime, datetime]:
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
            attempt = await load_model_attempt(session, access, attempt_id)
            if attempt.job_id != job.id or attempt.lease_token != lease.token:
                raise StaleJobLease()
            consent, policy, descriptor = await load_question_consent(session, access, job.id)
            if (
                consent.id != consent_id
                or attempt.provider != descriptor.provider
                or attempt.model_reference != descriptor.model_reference
            ):
                raise ModelPolicyUnavailable()
            descriptor.require_configuration(settings, credential_version_id)
            metric_deadline = consent.expires_at
            if metric_consent_id is not None:
                metric_consent, _, metric_profile = await load_metric_model_consent(
                    session,
                    identity,
                    job.id,
                    expected_consent_id=metric_consent_id,
                )
                if (
                    metric_consent.question_consent_id != consent.id
                    or metric_consent.profile_id != policy.id
                    or metric_profile != descriptor
                ):
                    raise ModelPolicyUnavailable()
                metric_deadline = metric_consent.expires_at
            if (
                await session.scalar(
                    select(ModelIssuedEffect.id).where(
                        ModelIssuedEffect.id == attempt.id,
                        ModelIssuedEffect.organization_id == access.organization_id,
                        ModelIssuedEffect.creator_membership_id == access.membership_id,
                    )
                )
                is not None
                or await session.scalar(
                    select(ModelAttemptObservation.id).where(
                        ModelAttemptObservation.attempt_id == attempt.id,
                        ModelAttemptObservation.organization_id == access.organization_id,
                        ModelAttemptObservation.creator_membership_id == access.membership_id,
                    )
                )
                is not None
            ):
                raise ModelEffectConflict()
            row = ModelIssuedEffect(
                id=attempt.id,
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                consent_id=consent.id,
                metric_consent_id=metric_consent_id,
                created_at=now,
                dispatch_deadline_at=min(
                    job.lease_expires_at,
                    job.deadline_at,
                    consent.expires_at,
                    policy.expires_at,
                    metric_deadline,
                ),
            )
            session.add(row)
            await session.flush()
            await AuditRepository(session, access).record(
                ModelEffectAction.METRIC_ISSUED
                if metric_consent_id is not None
                else ModelEffectAction.ISSUED,
                "allowed",
                row.id,
            )
            return row.id, row.created_at, row.dispatch_deadline_at
