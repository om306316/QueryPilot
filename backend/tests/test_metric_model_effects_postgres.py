import asyncio
from contextlib import asynccontextmanager
from unittest.mock import Mock
from uuid import uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.providers.settings import ModelProviderSettings, ProviderKind
from backend.app.models import ModelIssuedEffect, ModelKeyResolution
from backend.app.security.authorization import AccessDenied
from backend.app.security.catalog_columns import RelationColumns
from backend.app.security.model_attempts import ModelObservation
from backend.app.security.model_credentials import ModelKeyDecryptor
from backend.app.security.model_effects import ModelEffectAction, ModelEffectConflict
from backend.app.security.model_policy import ModelPolicyUnavailable
from backend.app.security.source_policy import SourceScope
from backend.app.services.analysis_jobs import database_clock
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.model_attempts import ModelAttemptLedger
from backend.app.services.model_credentials import ModelKeyResolver
from backend.app.services.model_effects import ModelEffectLedger
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_jobs_postgres import control
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_metric_model_consent_postgres import context
from backend.tests.test_model_attempts_postgres import SPEC
from backend.tests.test_semantic_metrics import RELATION

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


@asynccontextmanager
async def effects():
    async with context() as (
        fixture,
        _,
        source,
        catalog,
        _,
        policies,
        inputs,
        parent,
        policy,
        profile,
        metric,
        consent_service,
    ):
        question = await policy.consent(fixture.identity(), parent.id, profile.id)
        metadata = await consent_service.consent(
            fixture.identity(),
            parent.id,
            source.id,
            metric.key,
            expected_metric_version_id=metric.id,
        )
        jobs = await control(fixture, inputs)
        await jobs.enqueue(fixture.identity(), parent.id)
        lease = await jobs.claim(fixture.identity(), parent.id)
        async with async_sessionmaker(fixture.engine).begin() as session:
            await session.execute(
                text(
                    "GRANT SELECT, INSERT ON model_attempts, model_attempt_observations, "
                    f"model_issued_effects TO {fixture.quoted_role}"
                )
            )
        accounting = ModelAttemptLedger(inputs.writes)
        attempt = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
        resolved = await consent_service.resolve(fixture.identity(), parent.id)
        settings = ModelProviderSettings(
            enabled=True,
            provider=ProviderKind.OPENAI,
            model="synthetic-model",
            api_key=SecretStr("synthetic-key"),
        )
        yield (
            fixture,
            source,
            catalog,
            policies,
            inputs,
            accounting,
            ModelEffectLedger(inputs.writes),
            lease,
            question,
            metadata,
            attempt,
            settings,
            resolved.profile.credential_version_id,
        )


async def count(fixture):
    async with async_sessionmaker(fixture.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(
                ModelIssuedEffect,
            )
            .where(ModelIssuedEffect.organization_id == fixture.organizations[0])
        )


def test_metric_issue_is_exact_scoped_irreversible_and_unknown_until_observed() -> None:
    async def run() -> None:
        async with effects() as (
            fixture,
            _,
            _,
            _,
            inputs,
            accounting,
            journal,
            lease,
            question,
            metadata,
            attempt,
            settings,
            credential,
        ):
            issued = await journal.mark_metric_issued(
                fixture.identity(),
                lease,
                attempt.id,
                question.id,
                metadata.id,
                settings,
                credential,
            )
            assert issued.scope == "question_and_single_metric_definition"
            assert issued.metric_consent_id == metadata.id and issued.id == attempt.id
            assert issued.dispatch_deadline_at <= min(lease.expires_at, metadata.expires_at)
            assert not (await accounting.usage(fixture.identity(), lease.job_id)).fully_observed
            with pytest.raises(ModelEffectConflict):
                await journal.mark_metric_issued(
                    fixture.identity(),
                    lease,
                    attempt.id,
                    question.id,
                    metadata.id,
                    settings,
                    credential,
                )
            with pytest.raises(ModelEffectConflict):
                await journal.mark_issued(
                    fixture.identity(),
                    lease,
                    attempt.id,
                    question.id,
                    settings,
                    credential,
                )
            assert await count(fixture) == 1 and inputs.unwrapper.calls == 0

    asyncio.run(run())


def test_question_only_issue_never_silently_upgrades_even_with_metric_consent() -> None:
    async def run() -> None:
        async with effects() as (
            fixture,
            _,
            _,
            _,
            _,
            _,
            journal,
            lease,
            question,
            metadata,
            attempt,
            settings,
            credential,
        ):
            issued = await journal.mark_issued(
                fixture.identity(),
                lease,
                attempt.id,
                question.id,
                settings,
                credential,
            )
            assert issued.scope == "question_text_only"
            with pytest.raises(ModelEffectConflict):
                await journal.mark_metric_issued(
                    fixture.identity(),
                    lease,
                    attempt.id,
                    question.id,
                    metadata.id,
                    settings,
                    credential,
                )
            async with async_sessionmaker(fixture.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(ModelIssuedEffect.metric_consent_id).where(
                            ModelIssuedEffect.id == issued.id,
                        )
                    )
                    is None
                )

    asyncio.run(run())


@pytest.mark.parametrize("change", ["consent", "columns", "observed"])
def test_metric_issue_rejects_wrong_or_stale_authority_before_recording_external_work(
    change,
) -> None:
    async def run() -> None:
        async with effects() as (
            fixture,
            source,
            catalog,
            policies,
            _,
            accounting,
            journal,
            lease,
            question,
            metadata,
            attempt,
            settings,
            credential,
        ):
            if change == "columns":
                await policies.grant(
                    fixture.identity(),
                    source.id,
                    fixture.memberships[0],
                    SourceScope.CATALOG_READ,
                    (RelationColumns(RELATION, ("id",)),),
                    expected_revision=1,
                    expected_eligibility_revision=1,
                    expected_catalog_version_id=catalog.id,
                )
            elif change == "observed":
                await accounting.observe(
                    fixture.identity(),
                    lease,
                    attempt.id,
                    ModelObservation(outcome="cancelled", input_tokens=0, output_tokens=0),
                )
            with pytest.raises((AccessDenied, ModelEffectConflict)):
                await journal.mark_metric_issued(
                    fixture.identity(),
                    lease,
                    attempt.id,
                    question.id,
                    uuid4() if change == "consent" else metadata.id,
                    settings,
                    credential,
                )
            assert await count(fixture) == 0

    asyncio.run(run())


def test_metric_issue_receipt_never_escapes_a_deferred_audit_failure() -> None:
    async def run() -> None:
        async with effects() as (
            fixture,
            _,
            _,
            _,
            _,
            _,
            journal,
            lease,
            question,
            metadata,
            attempt,
            settings,
            credential,
        ):
            async with deferred_audit_failure(fixture, ModelEffectAction.METRIC_ISSUED):
                with pytest.raises(DBAPIError, match="synthetic deferred"):
                    await journal.mark_metric_issued(
                        fixture.identity(),
                        lease,
                        attempt.id,
                        question.id,
                        metadata.id,
                        settings,
                        credential,
                    )
            assert await count(fixture) == 0

    asyncio.run(run())


def test_database_metric_issue_guard_independently_rejects_changed_column_policy() -> None:
    async def run() -> None:
        async with effects() as (
            fixture,
            source,
            catalog,
            policies,
            inputs,
            _,
            _,
            lease,
            question,
            metadata,
            attempt,
            _,
            _,
        ):
            await policies.grant(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.CATALOG_READ,
                (RelationColumns(RELATION, ("id",)),),
                expected_revision=1,
                expected_eligibility_revision=1,
                expected_catalog_version_id=catalog.id,
            )
            with pytest.raises(DBAPIError, match="model metric issue requires exact"):
                async with inputs.writes.begin() as session:
                    await load_question_owner(session, fixture.identity())
                    session.add(
                        ModelIssuedEffect(
                            id=attempt.id,
                            organization_id=fixture.organizations[0],
                            creator_membership_id=fixture.memberships[0],
                            consent_id=question.id,
                            metric_consent_id=metadata.id,
                            created_at=await database_clock(session),
                            dispatch_deadline_at=min(lease.expires_at, question.expires_at),
                        )
                    )
            assert await count(fixture) == 0

    asyncio.run(run())


def test_question_only_key_resolver_rejects_metric_scope_before_unwrap() -> None:
    async def run() -> None:
        async with effects() as (
            fixture,
            _,
            _,
            _,
            inputs,
            _,
            journal,
            lease,
            question,
            metadata,
            attempt,
            settings,
            credential,
        ):
            issued = await journal.mark_metric_issued(
                fixture.identity(),
                lease,
                attempt.id,
                question.id,
                metadata.id,
                settings,
                credential,
            )
            decryptor = Mock(spec=ModelKeyDecryptor)
            with pytest.raises(ModelPolicyUnavailable):
                await ModelKeyResolver(inputs.writes, decryptor).resolve(
                    fixture.identity(),
                    lease,
                    issued.id,
                )
            decryptor.decrypt.assert_not_called()

    asyncio.run(run())


def test_database_question_key_scope_guard_rejects_metric_effect_independently() -> None:
    async def run() -> None:
        async with effects() as (
            fixture,
            _,
            _,
            _,
            inputs,
            _,
            journal,
            lease,
            question,
            metadata,
            attempt,
            settings,
            credential,
        ):
            issued = await journal.mark_metric_issued(
                fixture.identity(),
                lease,
                attempt.id,
                question.id,
                metadata.id,
                settings,
                credential,
            )
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(f"GRANT INSERT ON model_key_resolutions TO {fixture.quoted_role}")
                )
            with pytest.raises(
                DBAPIError, match="question key resolution cannot accept metric scope"
            ):
                async with inputs.writes.begin() as session:
                    await load_question_owner(session, fixture.identity())
                    session.add(
                        ModelKeyResolution(
                            id=issued.id,
                            organization_id=fixture.organizations[0],
                            creator_membership_id=fixture.memberships[0],
                            credential_id=credential,
                            created_at=await database_clock(session),
                        )
                    )

    asyncio.run(run())
