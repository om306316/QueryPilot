from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models import MetricVersion, ModelAttemptObservation, ModelIssuedEffect
from backend.app.models.model_credentials import ModelKeyResolution
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease, JobStatus, StaleJobLease
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.model_credentials import ResolvedMetricModelKey, ResolvedModelKey
from backend.app.security.model_policy import ModelPolicyAction, ModelPolicyUnavailable
from backend.app.services.analysis_jobs import (
    database_clock,
    load_owned_job,
    load_owned_request,
    require_current_request,
)
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.metric_intake_context import MetricIntakeContext, monetary_vocabulary
from backend.app.services.metric_model_consent import load_metric_model_consent
from backend.app.services.model_credentials import load_live_model_key_deadline
from backend.app.services.model_policy import load_question_consent


async def model_dispatch_window(
    sessions: async_sessionmaker[AsyncSession],
    identity: VerifiedIdentity,
    lease: JobLease,
    effect_id: UUID,
    key: ResolvedModelKey | ResolvedMetricModelKey,
    *,
    context: MetricIntakeContext | None = None,
) -> tuple[float, int]:
    """Fresh scope/lease observation, never a reusable dispatch authorization."""
    metric_id = key.metric_consent_id if isinstance(key, ResolvedMetricModelKey) else None
    if isinstance(key, ResolvedMetricModelKey) and not isinstance(metric_id, UUID):
        raise ModelPolicyUnavailable()
    if (metric_id is None) != (context is None):
        raise ModelPolicyUnavailable()
    async with sessions.begin() as session:
        access = await load_question_owner(session, identity)
        job = await load_owned_job(session, access, lease.job_id)
        require_current_request(
            await load_owned_request(session, access, job.id),
            access,
            identity,
        )
        if (
            job.status != JobStatus.RUNNING
            or job.lease_token != lease.token
            or job.lease_expires_at is None
        ):
            raise StaleJobLease()
        consent, profile, descriptor = await load_question_consent(session, access, job.id)
        descriptor.require_configuration(key.settings, key.credential_version_id)
        metadata_deadline = consent.expires_at
        if context is not None:
            metadata, definition, metric_profile = await load_metric_model_consent(
                session,
                identity,
                job.id,
                expected_consent_id=metric_id,
            )
            revision = await session.scalar(
                select(MetricVersion.revision).where(
                    MetricVersion.id == metadata.metric_version_id,
                    MetricVersion.organization_id == access.organization_id,
                    MetricVersion.source_id == metadata.source_id,
                )
            )
            if (
                revision is None
                or metric_profile != descriptor
                or context.metric_consent_id != metadata.id
                or context.source_id != metadata.source_id
                or context.catalog_version_id != metadata.catalog_version_id
                or context.metric_version_id != metadata.metric_version_id
                or context.content_sha256 != metadata.content_sha256
                or context.item.metrics != (monetary_vocabulary(definition, revision),)
                or context.expires_at > metadata.expires_at
            ):
                raise ModelPolicyUnavailable()
            metadata_deadline = min(metadata.expires_at, context.expires_at)
            await AuditRepository(session, access).record(
                ModelPolicyAction.METRIC_RESOLVED,
                "allowed",
                metadata.id,
            )
        effect = await session.scalar(
            select(ModelIssuedEffect).where(
                ModelIssuedEffect.id == effect_id,
                ModelIssuedEffect.organization_id == access.organization_id,
                ModelIssuedEffect.creator_membership_id == access.membership_id,
                ModelIssuedEffect.consent_id == consent.id,
                ModelIssuedEffect.metric_consent_id == metric_id,
            )
        )
        resolution = await session.scalar(
            select(ModelKeyResolution.id).where(
                ModelKeyResolution.id == effect_id,
                ModelKeyResolution.organization_id == access.organization_id,
                ModelKeyResolution.creator_membership_id == access.membership_id,
                ModelKeyResolution.credential_id == key.credential_version_id,
                ModelKeyResolution.metric_consent_id == metric_id,
            )
        )
        observed = await session.scalar(
            select(ModelAttemptObservation.id).where(
                ModelAttemptObservation.attempt_id == effect_id,
                ModelAttemptObservation.organization_id == access.organization_id,
                ModelAttemptObservation.creator_membership_id == access.membership_id,
            )
        )
        if effect is None or resolution is None or observed is not None:
            raise ModelPolicyUnavailable()
        key_deadline = await load_live_model_key_deadline(
            session, access, key.credential_version_id
        )
        deadline = min(
            key.expires_at,
            key_deadline,
            effect.dispatch_deadline_at,
            job.lease_expires_at,
            job.deadline_at,
            consent.expires_at,
            profile.expires_at,
            metadata_deadline,
        )
        return (deadline - await database_clock(session)).total_seconds(), job.max_reported_tokens
