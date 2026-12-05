import asyncio
from contextlib import asynccontextmanager
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.models import Membership, MetricModelConsent, User
from backend.app.security.authorization import AccessDenied, Role, VerifiedIdentity
from backend.app.security.catalog_columns import RelationColumns
from backend.app.security.model_policy import ModelPolicyAction, ModelPolicyUnavailable
from backend.app.security.source_policy import SourceScope
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.metric_model_consent import MetricModelConsentService
from backend.app.services.model_policy import ModelPolicyService
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_jobs_postgres import request
from backend.tests.test_analysis_questions_postgres import questions
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_metric_plans_postgres import approved
from backend.tests.test_model_policy import profile
from backend.tests.test_semantic_metrics import RELATION, definition
from backend.tests.test_semantic_metrics_postgres import metrics

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


@asynccontextmanager
async def context():
    async with (
        metrics() as (
            fixture,
            sources,
            source,
            catalog,
            semantic,
            _,
            policies,
            _,
        ),
        questions(fixture) as inputs,
    ):
        async with async_sessionmaker(fixture.engine).begin() as session:
            await session.execute(
                text(
                    "GRANT SELECT, INSERT ON model_profiles, model_profile_revocations, "
                    f"model_question_consents, metric_model_consents TO {fixture.quoted_role}"
                )
            )
        parent = await request(fixture, inputs)
        model_policy = ModelPolicyService(inputs.writes)
        registered = await model_policy.register(fixture.identity(), profile())
        metric = await approved(fixture, source, catalog, semantic)
        consent = MetricModelConsentService(inputs.writes)
        yield (
            fixture,
            sources,
            source,
            catalog,
            semantic,
            policies,
            inputs,
            parent,
            model_policy,
            registered,
            metric,
            consent,
        )


def test_question_only_consent_never_implies_metric_egress_and_exact_consent_is_idempotent() -> (
    None
):
    async def run() -> None:
        async with context() as (
            fixture,
            sources,
            source,
            _,
            _,
            _,
            inputs,
            parent,
            policy,
            registered,
            metric,
            consent,
        ):
            with pytest.raises(ModelPolicyUnavailable):
                await consent.consent(
                    fixture.identity(),
                    parent.id,
                    source.id,
                    metric.key,
                    expected_metric_version_id=metric.id,
                )
            question = await policy.consent(fixture.identity(), parent.id, registered.id)
            assert question.scope == "question_text_only"
            with pytest.raises(ModelPolicyUnavailable):
                await consent.resolve(fixture.identity(), parent.id)
            with pytest.raises(ModelPolicyUnavailable):
                await consent.consent(
                    fixture.identity(),
                    parent.id,
                    source.id,
                    metric.key,
                    expected_metric_version_id=uuid4(),
                )
            granted = await consent.consent(
                fixture.identity(),
                parent.id,
                source.id,
                metric.key,
                expected_metric_version_id=metric.id,
            )
            assert (
                await consent.consent(
                    fixture.identity(),
                    parent.id,
                    source.id,
                    metric.key,
                    expected_metric_version_id=metric.id,
                )
                == granted
            )
            assert granted.scope == "single_metric_definition_only"
            assert granted.expires_at <= question.expires_at
            resolved = await consent.resolve(fixture.identity(), parent.id)
            assert resolved.definition == definition()
            assert resolved.status == "requires_dispatch_gates"
            assert resolved.receipt.metric_version_id == metric.id
            with pytest.raises(AccessDenied):
                await SourceGrantService(sources.sessions).authorize(
                    fixture.identity(),
                    source.id,
                    SourceScope.QUERY_EXECUTE,
                )
            assert inputs.unwrapper.calls == 0

    asyncio.run(run())


@pytest.mark.parametrize("change", ["columns", "grant", "metric", "profile", "owner"])
def test_metric_consent_rechecks_every_current_authority_without_rebinding(change) -> None:
    async def run() -> None:
        async with context() as (
            fixture,
            sources,
            source,
            catalog,
            semantic,
            policies,
            _,
            parent,
            policy,
            registered,
            metric,
            consent,
        ):
            await policy.consent(fixture.identity(), parent.id, registered.id)
            await consent.consent(
                fixture.identity(),
                parent.id,
                source.id,
                metric.key,
                expected_metric_version_id=metric.id,
            )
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
            elif change == "grant":
                await SourceGrantService(sources.sessions).change(
                    fixture.identity(),
                    source.id,
                    fixture.memberships[0],
                    SourceScope.CATALOG_READ,
                    enabled=True,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )
            elif change == "metric":
                newer = await semantic.draft(
                    fixture.identity(),
                    source.id,
                    definition(description="Explicit revision."),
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
            elif change == "profile":
                await policy.revoke(fixture.identity(), registered.id)
            else:
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        update(User)
                        .where(
                            User.id == fixture.users[0],
                        )
                        .values(enabled=False)
                    )
            with pytest.raises(AccessDenied):
                await consent.resolve(fixture.identity(), parent.id)

    asyncio.run(run())


def test_metric_consent_requires_exact_admin_owner_and_cannot_override_owner_scope() -> None:
    async def run() -> None:
        async with context() as (
            fixture,
            _,
            source,
            _,
            _,
            _,
            _,
            parent,
            policy,
            registered,
            metric,
            consent,
        ):
            await policy.consent(fixture.identity(), parent.id, registered.id)
            await consent.consent(
                fixture.identity(),
                parent.id,
                source.id,
                metric.key,
                expected_metric_version_id=metric.id,
            )
            async with async_sessionmaker(fixture.engine).begin() as session:
                session.add(
                    Membership(
                        id=uuid4(),
                        organization_id=fixture.organizations[0],
                        user_id=fixture.users[1],
                        role=Role.ADMIN,
                        enabled=True,
                        revision=1,
                    )
                )
            other = VerifiedIdentity(fixture.users[1], fixture.organizations[0])
            for identity in (other, fixture.identity(1)):
                with pytest.raises(AccessDenied):
                    await consent.resolve(identity, parent.id)
                with pytest.raises(AccessDenied):
                    await consent.consent(
                        identity,
                        parent.id,
                        source.id,
                        metric.key,
                        expected_metric_version_id=metric.id,
                    )

    asyncio.run(run())


def test_metric_consent_and_metadata_delivery_release_nothing_on_deferred_audit_failure() -> None:
    async def run() -> None:
        async with context() as (
            fixture,
            _,
            source,
            _,
            _,
            _,
            _,
            parent,
            policy,
            registered,
            metric,
            consent,
        ):
            await policy.consent(fixture.identity(), parent.id, registered.id)
            async with deferred_audit_failure(fixture, ModelPolicyAction.METRIC_CONSENTED):
                with pytest.raises(DBAPIError, match="synthetic deferred"):
                    await consent.consent(
                        fixture.identity(),
                        parent.id,
                        source.id,
                        metric.key,
                        expected_metric_version_id=metric.id,
                    )
            async with async_sessionmaker(fixture.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(
                            MetricModelConsent,
                        )
                        .where(MetricModelConsent.request_id == parent.id)
                    )
                    == 0
                )
            await consent.consent(
                fixture.identity(),
                parent.id,
                source.id,
                metric.key,
                expected_metric_version_id=metric.id,
            )
            async with deferred_audit_failure(fixture, ModelPolicyAction.METRIC_RESOLVED):
                with pytest.raises(DBAPIError, match="synthetic deferred"):
                    await consent.resolve(fixture.identity(), parent.id)

    asyncio.run(run())


def test_metric_consent_database_guard_binds_digest_and_history_cannot_be_mutated() -> None:
    async def run() -> None:
        async with context() as (
            fixture,
            _,
            source,
            _,
            _,
            _,
            inputs,
            parent,
            policy,
            registered,
            metric,
            consent,
        ):
            await policy.consent(fixture.identity(), parent.id, registered.id)
            granted = await consent.consent(
                fixture.identity(),
                parent.id,
                source.id,
                metric.key,
                expected_metric_version_id=metric.id,
            )
            owners = async_sessionmaker(fixture.engine)
            async with owners.begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE, DELETE, TRUNCATE ON metric_model_consents "
                        f"TO {fixture.quoted_role}"
                    )
                )
                await session.execute(
                    text(
                        "GRANT TRUNCATE ON model_issued_effects, model_key_resolutions "
                        f"TO {fixture.quoted_role}"
                    )
                )
            with pytest.raises(DBAPIError, match="metric model consent requires"):
                async with inputs.writes.begin() as session:
                    await load_question_owner(session, fixture.identity())
                    await session.execute(
                        text("""
                        INSERT INTO metric_model_consents
                        SELECT :id, organization_id, creator_membership_id, request_id,
                               question_consent_id, profile_id, source_id, catalog_version_id,
                               metric_version_id, metric_key, :digest,
                               source_grant_id, source_grant_revision,
                               column_policy_id, column_policy_revision, created_at, expires_at
                        FROM metric_model_consents WHERE id = :existing
                    """),
                        {"id": uuid4(), "digest": "0" * 64, "existing": granted.id},
                    )
            for sql in (
                "UPDATE metric_model_consents SET metric_key = metric_key WHERE false",
                "DELETE FROM metric_model_consents WHERE false",
                "TRUNCATE metric_model_consents, model_issued_effects, model_key_resolutions",
            ):
                with pytest.raises(DBAPIError, match="model policy records are immutable"):
                    async with inputs.writes.begin() as session:
                        await session.execute(text(sql))

    asyncio.run(run())
