import asyncio
import json
from datetime import datetime
from time import monotonic
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_engine.intake.contracts import (
    Classification,
    IntakeBudget,
    IntakeStatus,
    IntentProposal,
)
from ai_engine.intake.prompts import CLASSIFY_V1, EXTRACT_V1
from ai_engine.intake.workflow import run_intake
from ai_engine.providers.contracts import (
    Output,
    ProviderFailure,
    ProviderFailureCode,
    StructuredReply,
    StructuredRequest,
)
from ai_engine.providers.settings import ModelProviderSettings
from backend.app.security.analysis_jobs import JobLease, JobStatus, StaleJobLease
from backend.app.security.analysis_outcomes import IntakeOutcomePayload, OutcomeAccountingConflict
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.model_attempts import ModelAttemptSpec, ModelObservation
from backend.app.security.model_credentials import ResolvedMetricModelKey, ResolvedModelKey
from backend.app.security.model_policy import ModelPolicyUnavailable, ProviderProfile
from backend.app.services.analysis_jobs import (
    database_clock,
    load_owned_job,
    load_owned_request,
    require_current_request,
)
from backend.app.services.analysis_outcomes import IntakeCheckpointWriter, IntakeReceipt
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.metric_intake_context import (
    MetricIntakeContext,
    MetricIntakeContextBuilder,
)
from backend.app.services.model_attempts import ModelAttemptLedger
from backend.app.services.model_credentials import ModelKeyResolver
from backend.app.services.model_dispatch import model_dispatch_window
from backend.app.services.model_effects import ModelEffectLedger
from backend.app.services.question_classifier import ProviderFactory


class _DurableIntakeProvider:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        identity: VerifiedIdentity,
        lease: JobLease,
        context: MetricIntakeContext,
        attempt_ids: tuple[UUID, UUID],
        consent_id: UUID,
        configuration: ModelProviderSettings,
        credential_id: UUID,
        keys: ModelKeyResolver,
        factory: ProviderFactory,
    ) -> None:
        self._sessions, self._identity, self._lease = sessions, identity, lease
        self._context, self._attempt_ids, self._consent_id = context, attempt_ids, consent_id
        self._configuration, self._credential_id = configuration, credential_id
        self._keys, self._factory = keys, factory
        self._ledger, self._effects = ModelAttemptLedger(sessions), ModelEffectLedger(sessions)
        self._next = 0

    def _validate(self, request: StructuredRequest[Output]) -> bool:
        classification = self._next == 0
        if self._next >= 2 or (
            request.schema_name != ("classification_v1" if classification else "intent_v1")
            or request.output_type is not (Classification if classification else IntentProposal)
            or request.instructions != (CLASSIFY_V1 if classification else EXTRACT_V1)
            or request.max_output_tokens != (128 if classification else 768)
            or request.input_text
            != (
                json.dumps({"question": self._context.item.question}, ensure_ascii=False)
                if classification
                else self._context.item.context_json()
            )
        ):
            raise ProviderFailure(ProviderFailureCode.REQUEST_INVALID)
        return classification

    async def generate(self, request: StructuredRequest[Output]) -> StructuredReply[Output]:
        classification = self._validate(request)
        attempt_id = self._attempt_ids[self._next]
        self._next += 1
        descriptor = ProviderProfile.from_settings(self._configuration, self._credential_id)
        await self._ledger.reserve(
            self._identity,
            self._lease,
            attempt_id,
            ModelAttemptSpec(
                provider=descriptor.provider,
                model_reference=descriptor.model_reference,
                requested_output_tokens=request.max_output_tokens,
            ),
        )
        key: ResolvedModelKey | ResolvedMetricModelKey
        if classification:
            await self._effects.mark_issued(
                self._identity,
                self._lease,
                attempt_id,
                self._consent_id,
                self._configuration,
                self._credential_id,
            )
            key = await self._keys.resolve(self._identity, self._lease, attempt_id)
        else:
            await self._effects.mark_metric_issued(
                self._identity,
                self._lease,
                attempt_id,
                self._consent_id,
                self._context.metric_consent_id,
                self._configuration,
                self._credential_id,
            )
            key = await self._keys.resolve_metric(
                self._identity,
                self._lease,
                attempt_id,
                self._context.metric_consent_id,
            )
        outgoing = StructuredRequest(
            request.schema_name,
            request.output_type,
            request.instructions
            if classification
            else (
                request.instructions
                + "\nClock and timezone remain local. Choose only a relative period enum."
            ),
            request.input_text if classification else self._context.model_payload_json(),
            request.max_output_tokens,
        )
        try:
            async with self._factory(key.settings) as provider:
                started = monotonic()
                seconds, _ = await model_dispatch_window(
                    self._sessions,
                    self._identity,
                    self._lease,
                    attempt_id,
                    key,
                    context=None if classification else self._context,
                )
                seconds -= monotonic() - started
                if seconds < 0.05:
                    raise ProviderFailure(ProviderFailureCode.TIMEOUT)
                async with asyncio.timeout(seconds):
                    reply = await provider.generate(outgoing)
        except TimeoutError:
            error = ProviderFailure(ProviderFailureCode.TIMEOUT)
            await self._observe_failure(attempt_id, error)
            raise error from None
        except ProviderFailure as error:
            await self._observe_failure(attempt_id, error)
            raise
        except asyncio.CancelledError:
            await self._ledger.observe(
                self._identity,
                self._lease,
                attempt_id,
                ModelObservation(outcome="cancelled"),
            )
            raise
        await self._ledger.observe(
            self._identity,
            self._lease,
            attempt_id,
            ModelObservation(
                outcome="succeeded",
                input_tokens=reply.usage.input_tokens,
                output_tokens=reply.usage.output_tokens,
            ),
        )
        return reply

    async def _observe_failure(self, attempt_id: UUID, error: ProviderFailure) -> None:
        await self._ledger.observe(
            self._identity,
            self._lease,
            attempt_id,
            ModelObservation(
                outcome="failed",
                failure_code=error.code,
                input_tokens=error.usage.input_tokens if error.usage is not None else None,
                output_tokens=error.usage.output_tokens if error.usage is not None else None,
            ),
        )


class MetricIntakeRunner:
    """Bounded, injected-provider intake; no default network or worker/API registration."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        contexts: MetricIntakeContextBuilder,
        keys: ModelKeyResolver,
        checkpoints: IntakeCheckpointWriter,
        provider_factory: ProviderFactory,
    ) -> None:
        self._sessions, self._contexts, self._keys = sessions, contexts, keys
        self._checkpoints, self._factory = checkpoints, provider_factory

    async def run(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        *,
        metric_consent_id: UUID,
        consent_id: UUID,
        attempt_ids: tuple[UUID, UUID],
        configuration: ModelProviderSettings,
        credential_version_id: UUID,
        reference_clock: datetime,
        timezone: str,
    ) -> IntakeReceipt:
        if (
            type(attempt_ids) is not tuple
            or len(attempt_ids) != 2
            or any(not isinstance(value, UUID) for value in attempt_ids)
            or attempt_ids[0] == attempt_ids[1]
        ):
            raise ModelPolicyUnavailable()
        context = await self._contexts.build(
            identity,
            lease,
            metric_consent_id=metric_consent_id,
            reference_clock=reference_clock,
            timezone=timezone,
        )
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            job = await load_owned_job(session, access, lease.job_id)
            require_current_request(
                await load_owned_request(session, access, job.id),
                access,
                identity,
            )
            seconds = (context.expires_at - await database_clock(session)).total_seconds()
            if job.status != JobStatus.RUNNING or job.lease_token != lease.token or seconds < 0.05:
                raise StaleJobLease()
            budget = IntakeBudget(
                max_model_calls=job.max_model_calls,
                max_reported_tokens=job.max_reported_tokens,
                deadline_seconds=min(30.0, seconds),
            )
        provider = _DurableIntakeProvider(
            self._sessions,
            identity,
            lease,
            context,
            attempt_ids,
            consent_id,
            configuration,
            credential_version_id,
            self._keys,
            self._factory,
        )
        outcome = await run_intake(context.item, provider=provider, budget=budget)
        snapshot = await ModelAttemptLedger(self._sessions).usage(identity, lease.job_id)
        if (
            outcome.calls != snapshot.reserved_calls
            or outcome.usage.known_input_tokens != snapshot.known_input_tokens
            or outcome.usage.known_output_tokens != snapshot.known_output_tokens
            or outcome.usage.fully_observed != snapshot.fully_observed
        ):
            raise OutcomeAccountingConflict()
        return await self._checkpoints.create(
            identity,
            lease,
            IntakeOutcomePayload(outcome=outcome),
            stop_intake=outcome.status != IntakeStatus.CANDIDATE,
        )
