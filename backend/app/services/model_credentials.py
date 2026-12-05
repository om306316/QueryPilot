import asyncio
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_engine.providers.settings import ModelProviderSettings, ProviderKind
from backend.app.connectors.credentials import CredentialEnvelope
from backend.app.models.model_attempts import ModelAttemptObservation
from backend.app.models.model_credentials import ModelCredential, ModelKeyResolution
from backend.app.models.model_effects import ModelIssuedEffect
from backend.app.models.tenancy import Membership, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease, JobStatus, StaleJobLease
from backend.app.security.authorization import Role, TenantAccess, VerifiedIdentity
from backend.app.security.model_credentials import (
    ModelCredentialAction,
    ModelCredentialContext,
    ModelCredentialPayload,
    ModelCredentialProtectionError,
    ModelKeyAlreadyResolved,
    ModelKeyDecryptor,
    ModelKeyEncryptor,
    ModelKeyReceipt,
    ResolvedMetricModelKey,
    ResolvedModelKey,
)
from backend.app.security.model_policy import (
    ModelPolicyConflict,
    ModelPolicyUnavailable,
    ProviderProfile,
)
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


def _context(row: ModelCredential) -> ModelCredentialContext:
    return ModelCredentialContext(
        row.organization_id, row.creator_membership_id, row.id, row.created_at
    )


async def load_live_model_key_deadline(
    session: AsyncSession, access: TenantAccess, credential_id: UUID
) -> datetime:
    deadline = await session.scalar(
        select(ModelCredential.expires_at)
        .join(
            Membership,
            Membership.id == ModelCredential.creator_membership_id,
        )
        .join(User)
        .where(
            ModelCredential.id == credential_id,
            ModelCredential.organization_id == access.organization_id,
            Membership.organization_id == access.organization_id,
            Membership.enabled.is_(True),
            User.enabled.is_(True),
            Membership.role == Role.ADMIN,
            Membership.revision == ModelCredential.membership_revision,
            User.auth_revision == ModelCredential.user_revision,
            ModelCredential.expires_at > func.clock_timestamp(),
        )
    )
    if deadline is None:
        raise ModelPolicyUnavailable()
    return deadline


class ModelKeyWriter:
    """Register validated environment configuration through wrapping only."""

    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], encryptor: ModelKeyEncryptor
    ) -> None:
        self._sessions, self._encryptor = sessions, encryptor

    async def register(
        self, identity: VerifiedIdentity, settings: ModelProviderSettings
    ) -> ModelKeyReceipt:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            if access.role != Role.ADMIN or settings.api_key is None:
                raise ModelPolicyUnavailable()
            credential_id = uuid4()
            profile = ProviderProfile.from_settings(settings, credential_id)
            last_slot = await session.scalar(
                select(func.max(ModelCredential.slot)).where(
                    ModelCredential.organization_id == access.organization_id
                )
            )
            slot = (last_slot if last_slot is not None else 0) + 1
            if slot > 100:
                raise ModelPolicyConflict()
            now = await database_clock(session)
            row = ModelCredential(
                id=credential_id,
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                slot=slot,
                user_revision=identity.auth_revision,
                membership_revision=access.membership_revision,
                created_at=now,
                expires_at=now + timedelta(days=7),
            )
            payload = ModelCredentialPayload(
                profile=profile,
                api_key=settings.api_key,
                deadline_seconds=settings.deadline_seconds,
            )
            try:
                async with asyncio.timeout(5):
                    envelope = await self._encryptor.encrypt(payload, _context(row))
            except TimeoutError:
                raise ModelCredentialProtectionError() from None
            row.key_id, row.envelope_version = envelope.key_id, envelope.version
            row.wrapped_key, row.nonce, row.ciphertext = (
                envelope.wrapped_key,
                envelope.nonce,
                envelope.ciphertext,
            )
            session.add(row)
            await session.flush()
            await AuditRepository(session, access).record(
                ModelCredentialAction.REGISTERED, "allowed", row.id
            )
            return ModelKeyReceipt(profile, row.expires_at)


class ModelKeyResolver:
    """Explicit scoped unwrap, restricted to exact live issued effects."""

    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], decryptor: ModelKeyDecryptor
    ) -> None:
        self._sessions, self._decryptor = sessions, decryptor

    async def resolve(
        self, identity: VerifiedIdentity, lease: JobLease, effect_id: UUID
    ) -> ResolvedModelKey:
        return await self._resolve(identity, lease, effect_id)

    async def resolve_metric(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        effect_id: UUID,
        metric_consent_id: UUID,
    ) -> ResolvedMetricModelKey:
        if not isinstance(metric_consent_id, UUID):
            raise ModelPolicyUnavailable()
        resolved = await self._resolve(
            identity,
            lease,
            effect_id,
            metric_consent_id=metric_consent_id,
        )
        return ResolvedMetricModelKey(
            resolved.credential_version_id,
            resolved.expires_at,
            resolved.settings,
            metric_consent_id,
        )

    async def _resolve(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        effect_id: UUID,
        *,
        metric_consent_id: UUID | None = None,
    ) -> ResolvedModelKey:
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
            attempt = await load_model_attempt(session, access, effect_id)
            if attempt.job_id != job.id or attempt.lease_token != lease.token:
                raise StaleJobLease()
            effect = await session.scalar(
                select(ModelIssuedEffect).where(
                    ModelIssuedEffect.id == effect_id,
                    ModelIssuedEffect.organization_id == access.organization_id,
                    ModelIssuedEffect.creator_membership_id == access.membership_id,
                )
            )
            consent, profile, descriptor = await load_question_consent(session, access, job.id)
            if (
                effect is None
                or effect.consent_id != consent.id
                or effect.metric_consent_id != metric_consent_id
                or effect.dispatch_deadline_at <= now
            ):
                raise ModelPolicyUnavailable()
            metric_deadline = consent.expires_at
            if metric_consent_id is not None:
                metadata, _, metric_profile = await load_metric_model_consent(
                    session,
                    identity,
                    job.id,
                    expected_consent_id=metric_consent_id,
                )
                if (
                    metadata.question_consent_id != consent.id
                    or metadata.profile_id != profile.id
                    or metric_profile != descriptor
                ):
                    raise ModelPolicyUnavailable()
                metric_deadline = metadata.expires_at
            if (
                await session.scalar(
                    select(ModelAttemptObservation.id).where(
                        ModelAttemptObservation.attempt_id == effect.id,
                        ModelAttemptObservation.organization_id == access.organization_id,
                        ModelAttemptObservation.creator_membership_id == access.membership_id,
                    )
                )
                is not None
            ):
                raise ModelPolicyUnavailable()
            if (
                await session.scalar(
                    select(ModelKeyResolution.id).where(
                        ModelKeyResolution.id == effect.id,
                        ModelKeyResolution.organization_id == access.organization_id,
                        ModelKeyResolution.creator_membership_id == access.membership_id,
                    )
                )
                is not None
            ):
                raise ModelKeyAlreadyResolved()
            credential = await session.scalar(
                select(ModelCredential).where(
                    ModelCredential.id == descriptor.credential_version_id,
                    ModelCredential.organization_id == access.organization_id,
                )
            )
            if credential is None or credential.expires_at <= now:
                raise ModelPolicyUnavailable()
            await load_live_model_key_deadline(session, access, credential.id)
            envelope = CredentialEnvelope(
                credential.key_id,
                credential.wrapped_key,
                credential.nonce,
                credential.ciphertext,
                credential.envelope_version,
            )
            try:
                async with asyncio.timeout(5):
                    payload = await self._decryptor.decrypt(envelope, _context(credential))
            except TimeoutError:
                raise ModelCredentialProtectionError() from None
            if payload.profile != descriptor:
                raise ModelCredentialProtectionError()
            if metric_consent_id is not None:
                await load_metric_model_consent(
                    session,
                    identity,
                    job.id,
                    expected_consent_id=metric_consent_id,
                )
            deadline = min(
                effect.dispatch_deadline_at,
                job.lease_expires_at,
                job.deadline_at,
                consent.expires_at,
                profile.expires_at,
                credential.expires_at,
                metric_deadline,
            )
            seconds = (deadline - await database_clock(session)).total_seconds()
            if seconds < 0.05:
                raise ModelPolicyUnavailable()
            settings = ModelProviderSettings(
                enabled=True,
                provider=descriptor.provider,
                api_key=payload.api_key,
                model=descriptor.model_reference
                if descriptor.provider == ProviderKind.OPENAI
                else None,
                azure_resource=descriptor.azure_resource,
                azure_deployment=descriptor.model_reference
                if descriptor.provider == ProviderKind.AZURE_OPENAI
                else None,
                azure_api_version="2024-10-21",
                deadline_seconds=min(payload.deadline_seconds, seconds),
            )
            session.add(
                ModelKeyResolution(
                    id=effect.id,
                    organization_id=access.organization_id,
                    creator_membership_id=access.membership_id,
                    credential_id=credential.id,
                    metric_consent_id=metric_consent_id,
                    created_at=await database_clock(session),
                )
            )
            await session.flush()
            await AuditRepository(session, access).record(
                ModelCredentialAction.METRIC_RESOLVED
                if metric_consent_id is not None
                else ModelCredentialAction.RESOLVED,
                "allowed",
                effect_id,
            )
            return ResolvedModelKey(credential.id, deadline, settings)
