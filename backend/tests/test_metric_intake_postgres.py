import asyncio
import json
from contextlib import asynccontextmanager
from uuid import uuid4

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.intake.contracts import IntakeFailure, IntakeStatus, QuestionClass
from ai_engine.providers.chat import ChatCompletionsProvider
from backend.app.connectors.credentials import CredentialDecryptor, CredentialEncryptor
from backend.app.models import IntakeCheckpoint, ModelIssuedEffect, ModelKeyResolution
from backend.app.security.analysis_jobs import JobStatus
from backend.app.security.analysis_outcomes import OutcomeAction, OutcomeDecryptor, OutcomeEncryptor
from backend.app.security.model_credentials import ModelCredentialAction
from backend.app.security.model_effects import ModelEffectAction, ModelEffectConflict
from backend.app.security.source_policy import SourceScope, SourceUnavailable
from backend.app.services.analysis_outcomes import IntakeCheckpointReader, IntakeCheckpointWriter
from backend.app.services.metric_intake import MetricIntakeRunner
from backend.app.services.metric_intake_context import MetricIntakeContextBuilder
from backend.app.services.model_policy import ModelPolicyService
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_metric_intake_context_postgres import CLOCK
from backend.tests.test_metric_model_keys_postgres import metric_keys
from backend.tests.test_model_credentials_postgres import count
from backend.tests.test_semantic_metrics import definition

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


def response(value, *, input_tokens=12):
    body = {
        "model": "synthetic-model",
        "choices": [
            {
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": json.dumps(value)},
            }
        ],
        "usage": {
            "prompt_tokens": input_tokens,
            "completion_tokens": 2,
            "total_tokens": input_tokens + 2,
        },
    }
    return httpx.Response(
        200,
        stream=httpx.ByteStream(json.dumps(body).encode()),
        headers={"Content-Type": "application/json"},
    )


def proposal():
    return {
        "metric_ids": [definition().key],
        "dimensions": [],
        "currency": "USD",
        "period": "last_two_complete_months",
        "unresolved": [],
        "requires_filter": False,
    }


@asynccontextmanager
async def runner(handler, *, invalidate_before_intent=False):
    async with metric_keys(issued=False, newer_metric=True) as (
        fixture,
        source,
        _,
        _,
        _,
        inputs,
        keys,
        jobs,
        accounting,
        lease,
        attempt,
        key,
        settings,
        metadata,
    ):
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = fixture.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(fixture.engine).begin() as session:
            await session.execute(
                text(f"GRANT INSERT ON intake_checkpoints TO {fixture.quoted_role}")
            )
            await session.execute(
                text(
                    "GRANT SELECT (id, organization_id, creator_membership_id, job_id, "
                    "lease_token, status, model_calls, known_input_tokens, known_output_tokens, "
                    f"fully_observed) ON intake_checkpoints TO {fixture.quoted_role}"
                )
            )
            await session.execute(text(f"GRANT SELECT ON intake_checkpoints TO {quoted}"))
        writer = IntakeCheckpointWriter(
            inputs.writes,
            OutcomeEncryptor(CredentialEncryptor(inputs.unwrapper.keys)),
        )
        reader = IntakeCheckpointReader(
            inputs.reads,
            OutcomeDecryptor(CredentialDecryptor(inputs.unwrapper)),
        )
        transport = httpx.MockTransport(handler)
        entries = 0

        @asynccontextmanager
        async def factory(resolved):
            nonlocal entries
            entries += 1
            if invalidate_before_intent and entries == 2:
                await SourceGrantService(inputs.writes).change(
                    fixture.identity(),
                    source.id,
                    fixture.memberships[0],
                    SourceScope.CATALOG_READ,
                    enabled=False,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=source.revision,
                )
            async with ChatCompletionsProvider(resolved, transport=transport) as provider:
                yield provider

        service = MetricIntakeRunner(
            inputs.writes,
            MetricIntakeContextBuilder(inputs.writes, inputs.reader),
            keys,
            writer,
            factory,
        )
        consent, _ = await ModelPolicyService(inputs.writes).resolve(
            fixture.identity(), lease.job_id
        )
        arguments = {
            "metric_consent_id": metadata.id,
            "consent_id": consent.id,
            "attempt_ids": (attempt.id, uuid4()),
            "configuration": settings,
            "credential_version_id": key.profile.credential_version_id,
            "reference_clock": CLOCK,
            "timezone": "America/New_York",
        }
        yield fixture, inputs, service, reader, jobs, accounting, lease, arguments


def test_graph_uses_exact_scopes_sealed_keys_and_durable_candidate_without_query_execution() -> (
    None
):
    async def run() -> None:
        requests = []

        def handler(request):
            requests.append(request)
            return response(
                {"question_class": "comparison"} if len(requests) == 1 else proposal(),
            )

        async with runner(handler) as (
            fixture,
            inputs,
            service,
            reader,
            jobs,
            accounting,
            lease,
            arguments,
        ):
            arguments["configuration"] = arguments["configuration"].model_copy(
                update={"api_key": SecretStr("synthetic-unsealed-key")}
            )
            await service.run(fixture.identity(), lease, **arguments)
            assert inputs.unwrapper.calls == 3
            outcome = (await reader.read(fixture.identity(), lease.job_id)).outcome
            assert outcome.status == IntakeStatus.CANDIDATE
            assert outcome.candidate.metrics[0].revision == 2
            assert outcome.candidate.currency == "USD"
            assert outcome.calls == 2 and outcome.usage.fully_observed
            assert outcome.usage.known_input_tokens == 24
            assert outcome.usage.known_output_tokens == 4
            assert (await jobs.get(fixture.identity(), lease.job_id)).status == JobStatus.RUNNING
            assert await count(fixture, ModelKeyResolution) == 2
            first, second = [json.loads(request.content) for request in requests]
            question = json.loads(first["messages"][1]["content"])
            context = json.loads(second["messages"][1]["content"])
            assert set(question) == {"question"}
            assert context == {
                "question": question["question"],
                "metrics": [
                    {
                        "id": definition().key,
                        "revision": 2,
                        "description": definition().description,
                        "currency": "USD",
                        "dimensions": [item.name for item in definition().dimensions],
                    }
                ],
            }
            assert all("tools" not in value for value in (first, second))
            assert all(
                request.headers["Authorization"] == "Bearer synthetic-model-key-must-not-echo"
                for request in requests
            )
            async with async_sessionmaker(fixture.engine).begin() as session:
                effects = list(
                    (
                        await session.scalars(
                            select(ModelIssuedEffect).where(
                                ModelIssuedEffect.id.in_(arguments["attempt_ids"]),
                            )
                        )
                    ).all()
                )
                scopes = {effect.id: effect.metric_consent_id for effect in effects}
                assert scopes[arguments["attempt_ids"][0]] is None
                assert scopes[arguments["attempt_ids"][1]] == arguments["metric_consent_id"]
            with pytest.raises(ModelEffectConflict):
                await service.run(fixture.identity(), lease, **arguments)
            assert len(requests) == 2
            assert (await accounting.usage(fixture.identity(), lease.job_id)).reserved_calls == 2

    asyncio.run(run())


@pytest.mark.parametrize("category", ["mutation", "forecast", "unknown"])
def test_nonanalytical_question_stops_after_one_question_only_call(category) -> None:
    async def run() -> None:
        requests = []

        def handler(request):
            requests.append(request)
            return response({"question_class": category})

        async with runner(handler) as (fixture, _, service, reader, jobs, _, lease, arguments):
            await service.run(fixture.identity(), lease, **arguments)
            outcome = (await reader.read(fixture.identity(), lease.job_id)).outcome
            assert outcome.question_class == QuestionClass(category)
            assert outcome.status != IntakeStatus.CANDIDATE
            assert outcome.calls == 1 and outcome.usage.fully_observed
            assert len(requests) == 1
            assert (
                await jobs.get(fixture.identity(), lease.job_id)
            ).status == JobStatus.INTAKE_STOPPED

    asyncio.run(run())


@pytest.mark.parametrize("failure", ["rate_limit", "extra_output", "token_budget"])
def test_intent_failure_is_durable_without_retry_or_fabricated_usage(failure) -> None:
    async def run() -> None:
        requests = []

        def handler(request):
            requests.append(request)
            if len(requests) == 1:
                return response({"question_class": "aggregation"})
            if failure == "rate_limit":
                return httpx.Response(429, headers={"Retry-After": "1"})
            output = proposal()
            if failure == "extra_output":
                output["sql"] = "SELECT unapproved"
            return response(output, input_tokens=10000 if failure == "token_budget" else 12)

        async with runner(handler) as (fixture, _, service, reader, jobs, _, lease, arguments):
            await service.run(fixture.identity(), lease, **arguments)
            outcome = (await reader.read(fixture.identity(), lease.job_id)).outcome
            assert outcome.status == IntakeStatus.FAILED and outcome.calls == 2
            assert outcome.failure == (
                IntakeFailure.TOKEN_BUDGET if failure == "token_budget" else IntakeFailure.PROVIDER
            )
            assert outcome.usage.fully_observed == (failure != "rate_limit")
            if failure == "token_budget":
                assert outcome.usage.known_input_tokens == 10012
            assert len(requests) == 2
            assert (
                await jobs.get(fixture.identity(), lease.job_id)
            ).status == JobStatus.INTAKE_STOPPED

    asyncio.run(run())


def test_source_revoked_after_scoped_key_resolution_prevents_intent_send() -> None:
    async def run() -> None:
        requests = []

        def handler(request):
            requests.append(request)
            return response({"question_class": "aggregation"})

        async with runner(handler, invalidate_before_intent=True) as (
            fixture,
            _,
            service,
            _,
            _,
            accounting,
            lease,
            arguments,
        ):
            with pytest.raises(SourceUnavailable):
                await service.run(fixture.identity(), lease, **arguments)
            assert len(requests) == 1
            usage = await accounting.usage(fixture.identity(), lease.job_id)
            assert usage.reserved_calls == 2 and not usage.fully_observed
            assert await count(fixture, IntakeCheckpoint) == 0
            assert await count(fixture, ModelKeyResolution) == 2

    asyncio.run(run())


def test_cancelled_in_flight_graph_preserves_unknown_usage_and_never_retries() -> None:
    async def run() -> None:
        entered = asyncio.Event()
        release = asyncio.Event()
        requests = []

        async def handler(request):
            requests.append(request)
            entered.set()
            await release.wait()
            return response({"question_class": "aggregation"})

        async with runner(handler) as (
            fixture,
            _,
            service,
            _,
            _,
            accounting,
            lease,
            arguments,
        ):
            task = asyncio.create_task(service.run(fixture.identity(), lease, **arguments))
            try:
                async with asyncio.timeout(10):
                    await entered.wait()
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            finally:
                release.set()
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
            usage = await accounting.usage(fixture.identity(), lease.job_id)
            assert len(requests) == 1
            assert usage.reserved_calls == 1 and not usage.fully_observed
            assert await count(fixture, IntakeCheckpoint) == 0

    asyncio.run(run())


@pytest.mark.parametrize(
    "action",
    [
        ModelEffectAction.METRIC_ISSUED,
        ModelCredentialAction.METRIC_RESOLVED,
        OutcomeAction.STORED,
    ],
)
def test_deferred_scoped_dispatch_audit_failure_does_not_release_a_receipt(action) -> None:
    async def run() -> None:
        requests = []

        def handler(request):
            requests.append(request)
            return response({"question_class": "aggregation"} if len(requests) == 1 else proposal())

        async with runner(handler) as (fixture, _, service, _, _, _, lease, arguments):
            async with deferred_audit_failure(fixture, action):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    await service.run(fixture.identity(), lease, **arguments)
            assert len(requests) == (2 if action == OutcomeAction.STORED else 1)
            assert await count(fixture, IntakeCheckpoint) == 0

    asyncio.run(run())
