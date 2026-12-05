import asyncio
import json
from contextlib import asynccontextmanager

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.intake.contracts import IntakeFailure, IntakeStatus, QuestionClass
from ai_engine.providers.chat import ChatCompletionsProvider
from ai_engine.providers.contracts import ProviderFailureCode
from backend.app.connectors.credentials import CredentialDecryptor, CredentialEncryptor
from backend.app.models import AnalysisRequest, IntakeCheckpoint, ModelKeyResolution, User
from backend.app.security.analysis_jobs import JobPolicy, JobStatus, StaleJobLease
from backend.app.security.analysis_outcomes import (
    OutcomeAction,
    OutcomeDecryptor,
    OutcomeEncryptor,
)
from backend.app.security.model_credentials import ModelCredentialAction
from backend.app.security.model_effects import ModelEffectConflict
from backend.app.security.model_policy import ModelPolicyUnavailable
from backend.app.services.analysis_outcomes import IntakeCheckpointReader, IntakeCheckpointWriter
from backend.app.services.question_classifier import QuestionClassifier
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_analysis_jobs_postgres import wait_until
from backend.tests.test_analysis_questions_postgres import questions
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_model_credentials_postgres import count, keys

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


async def classifier(fixture, services, handler, *, job_policy=None):
    _, resolver, jobs, policies, accounting, admin, lease, attempt, key, settings = await keys(
        fixture, services, issued=False, job_policy=job_policy
    )
    consent, _ = await policies.resolve(fixture.identity(), lease.job_id)
    async with services.reads.begin() as session:
        role = await session.scalar(text("SELECT current_user"))
    quoted = fixture.engine.dialect.identifier_preparer.quote(role)
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(text(f"GRANT INSERT ON intake_checkpoints TO {fixture.quoted_role}"))
        await session.execute(
            text(
                "GRANT SELECT (id, organization_id, creator_membership_id, job_id, "
                "lease_token, status, model_calls, known_input_tokens, known_output_tokens, "
                "fully_observed) "
                f"ON intake_checkpoints TO {fixture.quoted_role}"
            )
        )
        await session.execute(text(f"GRANT SELECT ON intake_checkpoints TO {quoted}"))
    writer = IntakeCheckpointWriter(
        services.writes, OutcomeEncryptor(CredentialEncryptor(services.unwrapper.keys))
    )
    reader = IntakeCheckpointReader(
        services.reads, OutcomeDecryptor(CredentialDecryptor(services.unwrapper))
    )
    transport = httpx.MockTransport(handler)
    runner = QuestionClassifier(
        services.writes,
        services.reader,
        resolver,
        writer,
        lambda resolved: ChatCompletionsProvider(resolved, transport=transport),
    )
    arguments = {
        "attempt_id": attempt.id,
        "consent_id": consent.id,
        "configuration": settings,
        "credential_version_id": key.profile.credential_version_id,
    }
    return runner, reader, jobs, accounting, admin, lease, arguments, resolver


def reply(category=QuestionClass.AGGREGATION, *, extra=False, input_tokens=12):
    output = {"question_class": category.value}
    if extra:
        output["sql"] = "DELETE FROM synthetic_table"
    body = {
        "model": "synthetic-model",
        "choices": [
            {
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": json.dumps(output)},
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


@pytest.mark.parametrize("category", list(QuestionClass))
def test_real_adapter_uses_only_exact_question_and_sealed_key_once_with_durable_usage(category):
    async def run():
        requests = []

        def handler(request):
            requests.append(request)
            return reply(category)

        async with database() as fixture, questions(fixture) as services:
            runner, reader, jobs, _, _, lease, arguments, _ = await classifier(
                fixture, services, handler
            )
            # A configuration descriptor cannot replace the sealed key material.
            arguments["configuration"] = arguments["configuration"].model_copy(
                update={"api_key": SecretStr("synthetic-unsealed-key")}
            )
            receipt = await runner.classify(fixture.identity(), lease, **arguments)
            outcome = (await reader.read(fixture.identity(), lease.job_id)).outcome
            assert outcome.question_class == category
            assert outcome.candidate is None and outcome.status != IntakeStatus.CANDIDATE
            assert outcome.calls == 1 and outcome.usage.fully_observed
            assert outcome.usage.known_input_tokens == 12
            assert outcome.usage.known_output_tokens == 2
            assert (
                await jobs.get(fixture.identity(), lease.job_id)
            ).status == JobStatus.INTAKE_STOPPED
            assert await count(fixture, IntakeCheckpoint) == 1
            assert await count(fixture, ModelKeyResolution) == 1
            async with async_sessionmaker(fixture.engine).begin() as session:
                parent = await session.get(AnalysisRequest, lease.job_id)
                assert parent is not None
                expected = await services.reader.read(fixture.identity(), parent.question_id)
                stored = await session.get(IntakeCheckpoint, receipt.id)
                assert stored is not None and expected.question.encode() not in stored.ciphertext
            assert len(requests) == 1
            wire = json.loads(requests[0].content)
            assert json.loads(wire["messages"][1]["content"]) == {"question": expected.question}
            assert "tools" not in wire and "tool_choice" not in wire
            assert requests[0].headers["Authorization"] == (
                "Bearer synthetic-model-key-must-not-echo"
            )
            with pytest.raises((ModelEffectConflict, StaleJobLease)):
                await runner.classify(fixture.identity(), lease, **arguments)
            assert len(requests) == 1

    asyncio.run(run())


@pytest.mark.parametrize("failure", ["rate_limit", "extra_output", "token_budget"])
def test_provider_failures_and_usage_overshoot_are_not_analytical_answers(failure):
    async def run():
        requests = []

        def handler(request):
            requests.append(request)
            return (
                httpx.Response(429)
                if failure == "rate_limit"
                else reply(
                    extra=failure == "extra_output",
                    input_tokens=9000 if failure == "token_budget" else 12,
                )
            )

        async with database() as fixture, questions(fixture) as services:
            runner, reader, _, accounting, _, lease, arguments, _ = await classifier(
                fixture, services, handler
            )
            await runner.classify(fixture.identity(), lease, **arguments)
            outcome = (await reader.read(fixture.identity(), lease.job_id)).outcome
            assert outcome.status == IntakeStatus.FAILED and outcome.candidate is None
            assert len(requests) == 1
            usage = await accounting.usage(fixture.identity(), lease.job_id)
            assert usage.fully_observed == (failure != "rate_limit")
            if failure == "rate_limit":
                assert outcome.provider_failure == ProviderFailureCode.RATE_LIMITED
            elif failure == "extra_output":
                assert outcome.provider_failure == ProviderFailureCode.OUTPUT_INVALID
            else:
                assert outcome.failure == IntakeFailure.TOKEN_BUDGET
                assert outcome.usage.known_input_tokens == 9000

    asyncio.run(run())


@pytest.mark.parametrize("change", ["key_registrar", "cancel"])
def test_authority_is_rechecked_after_key_delivery_before_network(change):
    async def run():
        requests = []

        def handler(request):
            requests.append(request)
            return reply()

        async with database() as fixture, questions(fixture) as services:
            runner, _, jobs, _, admin, lease, arguments, _ = await classifier(
                fixture, services, handler
            )
            original = runner._provider_factory

            @asynccontextmanager
            async def changed(settings):
                if change == "cancel":
                    await jobs.cancel(fixture.identity(), lease.job_id)
                else:
                    async with async_sessionmaker(fixture.engine).begin() as session:
                        await session.execute(
                            update(User)
                            .where(User.id == admin.user_id)
                            .values(auth_revision=User.auth_revision + 1)
                        )
                async with original(settings) as provider:
                    yield provider

            runner._provider_factory = changed
            with pytest.raises((ModelPolicyUnavailable, StaleJobLease)):
                await runner.classify(fixture.identity(), lease, **arguments)
            assert requests == []
            assert await count(fixture, ModelKeyResolution) == 1
            assert await count(fixture, IntakeCheckpoint) == 0

    asyncio.run(run())


@pytest.mark.parametrize("delay", ["key_return", "dispatch_commit"])
def test_expired_key_or_slow_dispatch_commit_cannot_start_network(delay, monkeypatch):
    async def run():
        requests = []

        def handler(request):
            requests.append(request)
            return reply()

        async with database() as fixture, questions(fixture) as services:
            runner, _, _, accounting, _, lease, arguments, resolver = await classifier(
                fixture,
                services,
                handler,
                job_policy=JobPolicy(job_seconds=5, lease_seconds=2),
            )
            target = resolver if delay == "key_return" else runner
            name = "resolve" if delay == "key_return" else "_dispatch_window"
            original = getattr(target, name)

            async def delayed(*args):
                result = await original(*args)
                await wait_until(fixture, lease.expires_at)
                return result

            monkeypatch.setattr(target, name, delayed)
            with pytest.raises(StaleJobLease):
                await runner.classify(fixture.identity(), lease, **arguments)
            assert requests == []
            assert not (await accounting.usage(fixture.identity(), lease.job_id)).fully_observed
            assert await count(fixture, IntakeCheckpoint) == 0

    asyncio.run(run())


def test_cancellation_records_unknown_usage_without_checkpoint_or_retry():
    async def run():
        requests = []

        async def handler(request):
            requests.append(request)
            raise asyncio.CancelledError()

        async with database() as fixture, questions(fixture) as services:
            runner, _, _, accounting, _, lease, arguments, _ = await classifier(
                fixture, services, handler
            )
            with pytest.raises(asyncio.CancelledError):
                await runner.classify(fixture.identity(), lease, **arguments)
            assert len(requests) == 1
            assert not (await accounting.usage(fixture.identity(), lease.job_id)).fully_observed
            assert await count(fixture, IntakeCheckpoint) == 0
            with pytest.raises(ModelEffectConflict):
                await runner.classify(fixture.identity(), lease, **arguments)
            assert len(requests) == 1

    asyncio.run(run())


@pytest.mark.parametrize("action", [ModelCredentialAction.RESOLVED, OutcomeAction.STORED])
def test_no_stage_receipt_escapes_deferred_commit_failure_and_dispatch_never_repeats(action):
    async def run():
        requests = []

        def handler(request):
            requests.append(request)
            return reply()

        async with database() as fixture, questions(fixture) as services:
            runner, _, _, accounting, _, lease, arguments, _ = await classifier(
                fixture, services, handler
            )
            async with deferred_audit_failure(fixture, action):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    await runner.classify(fixture.identity(), lease, **arguments)
            assert len(requests) == (1 if action == OutcomeAction.STORED else 0)
            assert await count(fixture, IntakeCheckpoint) == 0
            assert (await accounting.usage(fixture.identity(), lease.job_id)).fully_observed == (
                action == OutcomeAction.STORED
            )
            with pytest.raises(ModelEffectConflict):
                await runner.classify(fixture.identity(), lease, **arguments)
            assert len(requests) == (1 if action == OutcomeAction.STORED else 0)

    asyncio.run(run())
