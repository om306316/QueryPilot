import asyncio
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from time import monotonic
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_engine.intake.contracts import IntakeFailure, IntakeOutcome, IntakeStatus, UsageLedger
from ai_engine.intake.question_only import (
    CLASSIFICATION_OUTPUT_TOKENS,
    classification_outcome,
    classification_request,
)
from ai_engine.providers.contracts import ProviderFailure, ProviderFailureCode, StructuredProvider
from ai_engine.providers.settings import ModelProviderSettings
from backend.app.models.model_attempts import ModelAttemptObservation
from backend.app.models.model_credentials import ModelKeyResolution
from backend.app.models.model_effects import ModelIssuedEffect
from backend.app.security.analysis_jobs import JobLease, JobStatus, StaleJobLease
from backend.app.security.analysis_outcomes import IntakeOutcomePayload
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.model_attempts import ModelAttemptSpec, ModelObservation
from backend.app.security.model_credentials import ResolvedModelKey
from backend.app.security.model_policy import ModelPolicyUnavailable, ProviderProfile
from backend.app.services.analysis_jobs import (
    database_clock,
    load_owned_job,
    load_owned_request,
    require_current_request,
)
from backend.app.services.analysis_outcomes import IntakeCheckpointWriter, IntakeReceipt
from backend.app.services.analysis_questions import QuestionReader, load_question_owner
from backend.app.services.model_attempts import ModelAttemptLedger
from backend.app.services.model_credentials import ModelKeyResolver, load_live_model_key_deadline
from backend.app.services.model_effects import ModelEffectLedger
from backend.app.services.model_policy import load_question_consent

ProviderFactory = Callable[[ModelProviderSettings], AbstractAsyncContextManager[StructuredProvider]]


class QuestionClassifier:
    """One question-only call; injected providers must not dispatch before generate."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        questions: QuestionReader,
        keys: ModelKeyResolver,
        checkpoints: IntakeCheckpointWriter,
        provider_factory: ProviderFactory,
    ) -> None:
        self._sessions, self._questions, self._keys = sessions, questions, keys
        self._checkpoints, self._provider_factory = checkpoints, provider_factory
        self._accounting = ModelAttemptLedger(sessions)
        self._effects = ModelEffectLedger(sessions)

    async def _question(self, identity: VerifiedIdentity, lease: JobLease) -> str:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            request = await load_owned_request(session, access, lease.job_id)
            require_current_request(request, access, identity)
            question_id = request.question_id
        return (await self._questions.read(identity, question_id)).question

    async def _dispatch_window(
        self, identity: VerifiedIdentity, lease: JobLease, effect_id: UUID, key: ResolvedModelKey
    ) -> tuple[float, int]:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            job = await load_owned_job(session, access, lease.job_id)
            require_current_request(
                await load_owned_request(session, access, job.id), access, identity
            )
            if (
                job.status != JobStatus.RUNNING
                or job.lease_token != lease.token
                or job.lease_expires_at is None
            ):
                raise StaleJobLease()
            consent, profile, descriptor = await load_question_consent(session, access, job.id)
            descriptor.require_configuration(key.settings, key.credential_version_id)
            effect = await session.scalar(
                select(ModelIssuedEffect).where(
                    ModelIssuedEffect.id == effect_id,
                    ModelIssuedEffect.organization_id == access.organization_id,
                    ModelIssuedEffect.creator_membership_id == access.membership_id,
                    ModelIssuedEffect.consent_id == consent.id,
                )
            )
            resolution = await session.scalar(
                select(ModelKeyResolution.id).where(
                    ModelKeyResolution.id == effect_id,
                    ModelKeyResolution.organization_id == access.organization_id,
                    ModelKeyResolution.creator_membership_id == access.membership_id,
                    ModelKeyResolution.credential_id == key.credential_version_id,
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
            )
            return (
                (deadline - await database_clock(session)).total_seconds(),
                job.max_reported_tokens,
            )

    async def classify(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        *,
        attempt_id: UUID,
        consent_id: UUID,
        configuration: ModelProviderSettings,
        credential_version_id: UUID,
    ) -> IntakeReceipt:
        question = await self._question(identity, lease)
        descriptor = ProviderProfile.from_settings(configuration, credential_version_id)
        await self._accounting.reserve(
            identity,
            lease,
            attempt_id,
            ModelAttemptSpec(
                provider=descriptor.provider,
                model_reference=descriptor.model_reference,
                requested_output_tokens=CLASSIFICATION_OUTPUT_TOKENS,
            ),
        )
        await self._effects.mark_issued(
            identity, lease, attempt_id, consent_id, configuration, credential_version_id
        )
        key = await self._keys.resolve(identity, lease, attempt_id)
        classification = None
        failure = None
        max_tokens = None
        try:
            async with self._provider_factory(key.settings) as provider:
                started = monotonic()
                seconds, max_tokens = await self._dispatch_window(identity, lease, attempt_id, key)
                # Subtract transaction/commit time without assuming synchronized host clocks.
                seconds -= monotonic() - started
                if seconds < 0.05:
                    raise ProviderFailure(ProviderFailureCode.TIMEOUT)
                async with asyncio.timeout(seconds):
                    reply = await provider.generate(classification_request(question))
                classification = reply.value
                observation = ModelObservation(
                    outcome="succeeded",
                    input_tokens=reply.usage.input_tokens,
                    output_tokens=reply.usage.output_tokens,
                )
        except TimeoutError:
            failure = ProviderFailureCode.TIMEOUT
            observation = ModelObservation(outcome="failed", failure_code=failure)
        except ProviderFailure as error:
            failure = error.code
            observation = ModelObservation(
                outcome="failed",
                failure_code=failure,
                input_tokens=error.usage.input_tokens if error.usage is not None else None,
                output_tokens=error.usage.output_tokens if error.usage is not None else None,
            )
        except asyncio.CancelledError:
            await self._accounting.observe(
                identity, lease, attempt_id, ModelObservation(outcome="cancelled")
            )
            raise
        await self._accounting.observe(identity, lease, attempt_id, observation)
        snapshot = await self._accounting.usage(identity, lease.job_id)
        usage = UsageLedger(
            known_input_tokens=snapshot.known_input_tokens,
            known_output_tokens=snapshot.known_output_tokens,
            fully_observed=snapshot.fully_observed,
        )
        outcome = (
            classification_outcome(classification, calls=snapshot.reserved_calls, usage=usage)
            if classification is not None
            else IntakeOutcome(
                status=IntakeStatus.FAILED,
                question_class=None,
                failure=IntakeFailure.PROVIDER,
                provider_failure=failure,
                calls=snapshot.reserved_calls,
                usage=usage,
            )
        )
        if (
            classification is not None
            and max_tokens is not None
            and usage.known_input_tokens + usage.known_output_tokens > max_tokens
        ):
            outcome = IntakeOutcome(
                status=IntakeStatus.FAILED,
                question_class=classification.question_class,
                failure=IntakeFailure.TOKEN_BUDGET,
                calls=snapshot.reserved_calls,
                usage=usage,
            )
        return await self._checkpoints.create(
            identity, lease, IntakeOutcomePayload(outcome=outcome), stop_intake=True
        )
