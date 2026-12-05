import asyncio
from dataclasses import replace
from datetime import timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlglot import parse_one

from ai_engine.intake.contracts import MetricReference
from backend.app.models import MetricModelConsent
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.catalog_columns import RelationColumns
from backend.app.security.source_policy import SourceAction, SourceScope, SourceUnavailable
from backend.app.services.candidate_metric_plans import CandidateMetricPlanner
from backend.app.services.column_policy import ColumnPolicyService
from backend.app.services.metric_plan_payloads import MetricPlanPayload
from backend.app.services.metric_plans import MetricPlanningRejected, MetricPlanningService
from backend.app.services.model_policy import ModelPolicyService
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_metric_intake_postgres import proposal, response, runner
from backend.tests.test_semantic_metrics import RELATION

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


async def grant_query(fixture, inputs, job_id):
    async with async_sessionmaker(fixture.engine).begin() as session:
        row = await session.scalar(
            select(MetricModelConsent).where(
                MetricModelConsent.request_id == job_id,
            )
        )
        source, catalog, profile = row.source_id, row.catalog_version_id, row.profile_id
    await SourceGrantService(inputs.writes).change(
        fixture.identity(),
        source,
        fixture.memberships[0],
        SourceScope.QUERY_EXECUTE,
        enabled=True,
        expected_revision=0,
        expected_membership_revision=1,
        expected_source_revision=1,
    )
    await ColumnPolicyService(inputs.writes).grant(
        fixture.identity(),
        source,
        fixture.memberships[0],
        SourceScope.QUERY_EXECUTE,
        (RelationColumns(RELATION, ("id", "event_time", "amount", "currency", "status")),),
        expected_revision=0,
        expected_eligibility_revision=1,
        expected_catalog_version_id=catalog,
    )
    return source, profile


def handler():
    calls = 0

    def reply(request):
        nonlocal calls
        calls += 1
        return response({"question_class": "comparison"} if calls == 1 else proposal())

    return reply


def test_encrypted_candidate_uses_exact_source_clock_and_only_query_authorized_selected_columns():
    async def run():
        async with runner(handler()) as (
            fixture,
            inputs,
            service,
            reader,
            _,
            _,
            lease,
            arguments,
        ):
            await service.run(fixture.identity(), lease, **arguments)
            source, _ = await grant_query(fixture, inputs, lease.job_id)
            expected = (await reader.read(fixture.identity(), lease.job_id)).outcome.candidate
            planner = CandidateMetricPlanner(
                inputs.writes, reader, MetricPlanningService(inputs.writes)
            )
            plan = await planner.plan(fixture.identity(), lease)
            payload = MetricPlanPayload.from_plan(plan)
            assert (
                MetricPlanPayload.model_validate_json(
                    payload.plaintext().get_secret_value(), strict=True
                )
                == payload
            )
            assert plan.source_id == source
            assert plan.calendar == expected.calendar
            assert plan.source_fence.grant.scope == SourceScope.QUERY_EXECUTE
            assert plan.status == "requires_execution_gates"
            assert len(plan.queries) == 2
            for query in plan.queries:
                assert parse_one(query.admission.sql, read="postgres").args.get("group") is None
                assert "region" not in query.admission.resolved_columns

    asyncio.run(run())


def test_model_metadata_consent_never_substitutes_for_independent_query_permission():
    async def run():
        async with runner(handler()) as (
            fixture,
            inputs,
            service,
            reader,
            _,
            _,
            lease,
            arguments,
        ):
            await service.run(fixture.identity(), lease, **arguments)
            planner = CandidateMetricPlanner(
                inputs.writes, reader, MetricPlanningService(inputs.writes)
            )
            with pytest.raises(AccessDenied):
                await planner.plan(fixture.identity(), lease)

    asyncio.run(run())


@pytest.mark.parametrize("change", ["cancel", "foreign"])
def test_unowned_or_cancelled_candidate_is_denied_before_outcome_decrypt(change):
    async def run():
        async with runner(handler()) as (
            fixture,
            inputs,
            service,
            reader,
            jobs,
            _,
            lease,
            arguments,
        ):
            await service.run(fixture.identity(), lease, **arguments)
            calls = inputs.unwrapper.calls
            if change == "cancel":
                await jobs.cancel(fixture.identity(), lease.job_id)
            planner = CandidateMetricPlanner(
                inputs.writes, reader, MetricPlanningService(inputs.writes)
            )
            with pytest.raises((AccessDenied, StaleJobLease)):
                await planner.plan(
                    fixture.identity(1) if change == "foreign" else fixture.identity(), lease
                )
            assert inputs.unwrapper.calls == calls

    asyncio.run(run())


def test_model_profile_revocation_does_not_grant_or_revoke_independent_query_authority():
    async def run():
        async with runner(handler()) as (
            fixture,
            inputs,
            service,
            reader,
            _,
            _,
            lease,
            arguments,
        ):
            await service.run(fixture.identity(), lease, **arguments)
            _, profile = await grant_query(fixture, inputs, lease.job_id)
            await ModelPolicyService(inputs.writes).revoke(fixture.identity(), profile)
            planner = CandidateMetricPlanner(
                inputs.writes, reader, MetricPlanningService(inputs.writes)
            )
            assert (
                await planner.plan(fixture.identity(), lease)
            ).status == "requires_execution_gates"

    asyncio.run(run())


def test_query_revocation_after_checkpoint_decrypt_is_rechecked_before_planning(monkeypatch):
    async def run():
        async with runner(handler()) as (
            fixture,
            inputs,
            service,
            reader,
            _,
            _,
            lease,
            arguments,
        ):
            await service.run(fixture.identity(), lease, **arguments)
            source, _ = await grant_query(fixture, inputs, lease.job_id)
            read = reader.read

            async def revoked_after_read(identity, job_id):
                result = await read(identity, job_id)
                await SourceGrantService(inputs.writes).change(
                    fixture.identity(),
                    source,
                    fixture.memberships[0],
                    SourceScope.QUERY_EXECUTE,
                    enabled=False,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )
                return result

            monkeypatch.setattr(reader, "read", revoked_after_read)
            planner = CandidateMetricPlanner(
                inputs.writes, reader, MetricPlanningService(inputs.writes)
            )
            with pytest.raises(SourceUnavailable):
                await planner.plan(fixture.identity(), lease)

    asyncio.run(run())


@pytest.mark.parametrize("change", ["currency", "revision", "calendar"])
def test_candidate_never_rebinds_currency_metric_revision_or_frozen_boundaries(change):
    async def run():
        async with runner(handler()) as (
            fixture,
            inputs,
            service,
            reader,
            _,
            _,
            lease,
            arguments,
        ):
            await service.run(fixture.identity(), lease, **arguments)
            source, _ = await grant_query(fixture, inputs, lease.job_id)
            candidate = (await reader.read(fixture.identity(), lease.job_id)).outcome.candidate
            if change == "currency":
                candidate = candidate.model_copy(update={"currency": "EUR"})
            if change == "revision":
                candidate = candidate.model_copy(
                    update={
                        "metrics": (MetricReference(id=candidate.metrics[0].id, revision=99),),
                    }
                )
            if change == "calendar":
                calendar = candidate.calendar
                first = replace(
                    calendar.months[0], start_utc=calendar.months[0].start_utc + timedelta(hours=1)
                )
                candidate = candidate.model_copy(
                    update={
                        "calendar": replace(
                            calendar,
                            months=(first, *calendar.months[1:]),
                        )
                    }
                )
            async with async_sessionmaker(fixture.engine).begin() as session:
                version = await session.scalar(
                    select(MetricModelConsent.metric_version_id).where(
                        MetricModelConsent.request_id == lease.job_id,
                    )
                )
            with pytest.raises(MetricPlanningRejected):
                await MetricPlanningService(inputs.writes).plan_candidate(
                    fixture.identity(),
                    source,
                    candidate.metrics[0].id,
                    expected_metric_version_id=version,
                    candidate=candidate,
                )

    asyncio.run(run())


def test_deferred_planning_audit_failure_never_releases_candidate_sql():
    async def run():
        async with runner(handler()) as (
            fixture,
            inputs,
            service,
            reader,
            _,
            _,
            lease,
            arguments,
        ):
            await service.run(fixture.identity(), lease, **arguments)
            await grant_query(fixture, inputs, lease.job_id)
            planner = CandidateMetricPlanner(
                inputs.writes, reader, MetricPlanningService(inputs.writes)
            )
            async with deferred_audit_failure(fixture, SourceAction.METRIC_PLANNED):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    await planner.plan(fixture.identity(), lease)

    asyncio.run(run())
