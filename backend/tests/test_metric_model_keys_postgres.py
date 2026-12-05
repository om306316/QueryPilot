import asyncio
from contextlib import asynccontextmanager
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.models import CredentialVersion, ModelKeyResolution, ModelQuestionConsent
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.catalog_columns import RelationColumns
from backend.app.security.model_attempts import ModelObservation
from backend.app.security.model_credentials import ModelCredentialAction, ModelKeyAlreadyResolved
from backend.app.security.model_policy import ModelPolicyUnavailable
from backend.app.security.source_policy import SourceScope, SourceUnavailable
from backend.app.services.analysis_jobs import database_clock
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.metric_model_consent import MetricModelConsentService
from backend.app.services.model_effects import ModelEffectLedger
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_questions_postgres import questions
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_metric_plans_postgres import approved
from backend.tests.test_model_credentials_postgres import count, keys
from backend.tests.test_semantic_metrics import RELATION, definition
from backend.tests.test_semantic_metrics_postgres import metrics

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


@asynccontextmanager
async def metric_keys(*, metric_issue=True, newer_metric=False, issued=True):
    async with (
        metrics() as (
            fixture,
            _,
            source,
            catalog,
            semantic,
            _,
            policies,
            _,
        ),
        questions(fixture) as inputs,
    ):
        _, resolver, jobs, _, accounting, _, lease, attempt, key, settings = await keys(
            fixture,
            inputs,
            issued=issued and not metric_issue,
        )
        async with inputs.reads.begin() as session:
            reader = await session.scalar(text("SELECT current_user"))
        quoted = fixture.engine.dialect.identifier_preparer.quote(reader)
        async with async_sessionmaker(fixture.engine).begin() as session:
            await session.execute(
                text(f"GRANT SELECT, INSERT ON metric_model_consents TO {fixture.quoted_role}")
            )
            await session.execute(
                text(
                    "GRANT SELECT ON metric_model_consents, data_sources, source_grants, "
                    "source_column_policies, source_catalog_heads, schema_versions, "
                    "metric_versions, "
                    f"metric_approvals TO {quoted}"
                )
            )
            question_id = await session.scalar(
                select(ModelQuestionConsent.id).where(
                    ModelQuestionConsent.request_id == lease.job_id
                )
            )
        metric = await approved(fixture, source, catalog, semantic)
        if newer_metric:
            newer = await semantic.draft(
                fixture.identity(),
                source.id,
                definition(),
                expected_revision=1,
                expected_catalog_version_id=catalog.id,
            )
            await semantic.approve(
                fixture.identity(),
                source.id,
                newer.key,
                newer.id,
                expected_revision=2,
                expected_catalog_version_id=catalog.id,
            )
            metric = newer
        metadata = await MetricModelConsentService(inputs.writes).consent(
            fixture.identity(),
            lease.job_id,
            source.id,
            metric.key,
            expected_metric_version_id=metric.id,
        )
        if metric_issue and issued:
            await ModelEffectLedger(inputs.writes).mark_metric_issued(
                fixture.identity(),
                lease,
                attempt.id,
                question_id,
                metadata.id,
                settings,
                key.profile.credential_version_id,
            )
        yield (
            fixture,
            source,
            catalog,
            semantic,
            policies,
            inputs,
            resolver,
            jobs,
            accounting,
            lease,
            attempt,
            key,
            settings,
            metadata,
        )


def test_exact_metric_key_scope_commits_once_and_never_implicitly_downgrades() -> None:
    async def run() -> None:
        async with metric_keys() as (
            fixture,
            _,
            _,
            _,
            _,
            inputs,
            resolver,
            _,
            _,
            lease,
            attempt,
            key,
            settings,
            metadata,
        ):
            with pytest.raises(ModelPolicyUnavailable):
                await resolver.resolve(fixture.identity(), lease, attempt.id)
            with pytest.raises(ModelPolicyUnavailable):
                await resolver.resolve_metric(fixture.identity(), lease, attempt.id, uuid4())
            assert inputs.unwrapper.calls == 0
            resolved = await resolver.resolve_metric(
                fixture.identity(),
                lease,
                attempt.id,
                metadata.id,
            )
            assert resolved.scope == "question_and_single_metric_definition"
            assert resolved.metric_consent_id == metadata.id
            assert resolved.credential_version_id == key.profile.credential_version_id
            assert resolved.settings.api_key == settings.api_key
            assert resolved.expires_at <= min(metadata.expires_at, lease.expires_at)
            assert "must-not-echo" not in repr(resolved)
            with pytest.raises(ModelKeyAlreadyResolved):
                await resolver.resolve_metric(fixture.identity(), lease, attempt.id, metadata.id)
            assert inputs.unwrapper.calls == 1
            async with async_sessionmaker(fixture.engine).begin() as session:
                stored = await session.get(ModelKeyResolution, attempt.id)
                assert stored is not None and stored.metric_consent_id == metadata.id
            with pytest.raises(DBAPIError, match="permission denied"):
                async with inputs.reads.begin() as session:
                    await session.execute(select(CredentialVersion.ciphertext))

    asyncio.run(run())


def test_metric_key_path_cannot_upgrade_a_question_only_effect() -> None:
    async def run() -> None:
        async with metric_keys(metric_issue=False) as (
            fixture,
            _,
            _,
            _,
            _,
            inputs,
            resolver,
            _,
            _,
            lease,
            attempt,
            _,
            _,
            metadata,
        ):
            with pytest.raises(ModelPolicyUnavailable):
                await resolver.resolve_metric(fixture.identity(), lease, attempt.id, metadata.id)
            assert inputs.unwrapper.calls == 0
            await resolver.resolve(fixture.identity(), lease, attempt.id)
            assert inputs.unwrapper.calls == 1

    asyncio.run(run())


@pytest.mark.parametrize("change", ["columns", "grant", "approval", "cancel", "observed"])
def test_metric_key_authority_is_rechecked_before_unwrap(change) -> None:
    async def run() -> None:
        async with metric_keys() as (
            fixture,
            source,
            catalog,
            semantic,
            policies,
            inputs,
            resolver,
            jobs,
            accounting,
            lease,
            attempt,
            _,
            _,
            metadata,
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
            if change == "grant":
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
            if change == "approval":
                newer = await semantic.draft(
                    fixture.identity(),
                    source.id,
                    definition(),
                    expected_revision=1,
                    expected_catalog_version_id=catalog.id,
                )
                await semantic.approve(
                    fixture.identity(),
                    source.id,
                    newer.key,
                    newer.id,
                    expected_revision=2,
                    expected_catalog_version_id=catalog.id,
                )
            if change == "cancel":
                await jobs.cancel(fixture.identity(), lease.job_id)
            if change == "observed":
                await accounting.observe(
                    fixture.identity(),
                    lease,
                    attempt.id,
                    ModelObservation(outcome="cancelled"),
                )
            with pytest.raises((ModelPolicyUnavailable, SourceUnavailable, StaleJobLease)):
                await resolver.resolve_metric(fixture.identity(), lease, attempt.id, metadata.id)
            assert inputs.unwrapper.calls == 0
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


def test_metadata_is_rechecked_after_crypto_before_secret_release(monkeypatch) -> None:
    async def run() -> None:
        async with metric_keys() as (
            fixture,
            source,
            _,
            _,
            _,
            inputs,
            resolver,
            _,
            _,
            lease,
            attempt,
            _,
            _,
            metadata,
        ):
            decrypt = resolver._decryptor.decrypt

            async def invalidate_after_decrypt(envelope, context):
                restored = await decrypt(envelope, context)
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        text(
                            "UPDATE source_grants SET enabled = false "
                            "WHERE organization_id = :tenant "
                            "AND source_id = :source AND scope = 'catalog.read'"
                        ),
                        {"tenant": fixture.organizations[0], "source": source.id},
                    )
                return restored

            monkeypatch.setattr(resolver._decryptor, "decrypt", invalidate_after_decrypt)
            with pytest.raises((ModelPolicyUnavailable, SourceUnavailable)):
                await resolver.resolve_metric(fixture.identity(), lease, attempt.id, metadata.id)
            assert inputs.unwrapper.calls == 1
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


@pytest.mark.parametrize("change", ["missing_scope", "wrong_scope", "revoked"])
def test_database_independently_rejects_wrong_or_stale_metric_key_scope(change) -> None:
    async def run() -> None:
        async with metric_keys() as (
            fixture,
            source,
            _,
            _,
            _,
            inputs,
            _,
            _,
            _,
            _,
            attempt,
            key,
            _,
            metadata,
        ):
            if change == "revoked":
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        text(
                            "UPDATE source_grants SET enabled = false "
                            "WHERE organization_id = :tenant "
                            "AND source_id = :source AND scope = 'catalog.read'"
                        ),
                        {"tenant": fixture.organizations[0], "source": source.id},
                    )
            message = (
                "exact current metadata consent"
                if change == "revoked"
                else "question key resolution cannot accept metric scope"
            )
            with pytest.raises(DBAPIError, match=message):
                async with inputs.reads.begin() as session:
                    access = await load_question_owner(session, fixture.identity())
                    session.add(
                        ModelKeyResolution(
                            id=attempt.id,
                            organization_id=access.organization_id,
                            creator_membership_id=access.membership_id,
                            credential_id=key.profile.credential_version_id,
                            metric_consent_id=(
                                None
                                if change == "missing_scope"
                                else uuid4()
                                if change == "wrong_scope"
                                else metadata.id
                            ),
                            created_at=await database_clock(session),
                        )
                    )
                    await session.flush()
            assert inputs.unwrapper.calls == 0
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


def test_deferred_scoped_key_audit_failure_prevents_secret_return() -> None:
    async def run() -> None:
        async with metric_keys() as (
            fixture,
            _,
            _,
            _,
            _,
            inputs,
            resolver,
            _,
            _,
            lease,
            attempt,
            _,
            _,
            metadata,
        ):
            async with deferred_audit_failure(fixture, ModelCredentialAction.METRIC_RESOLVED):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    await resolver.resolve_metric(
                        fixture.identity(), lease, attempt.id, metadata.id
                    )
            assert inputs.unwrapper.calls == 1
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())
