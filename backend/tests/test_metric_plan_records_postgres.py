import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.connectors.credentials import CredentialDecryptor, CredentialEncryptor
from backend.app.models import MetricPlanRecord
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.metric_plan_records import MetricPlanAction, MetricPlanAlreadyStored
from backend.app.security.source_policy import SourceScope, SourceUnavailable
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.candidate_metric_plans import CandidateMetricPlanner
from backend.app.services.metric_plan_payloads import MetricPlanDecryptor, MetricPlanEncryptor
from backend.app.services.metric_plan_records import (
    MetricPlanReader,
    MetricPlanWriter,
)
from backend.app.services.metric_plans import MetricPlanningService
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_candidate_metric_plans_postgres import grant_query, handler
from backend.tests.test_metric_intake_postgres import runner

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


@asynccontextmanager
async def staging():
    async with runner(handler()) as (fixture, inputs, intake, outcomes, jobs, _, lease, arguments):
        await intake.run(fixture.identity(), lease, **arguments)
        source, _ = await grant_query(fixture, inputs, lease.job_id)
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = fixture.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(fixture.engine).begin() as session:
            await session.execute(
                text(f"GRANT INSERT ON metric_plan_records TO {fixture.quoted_role}")
            )
            await session.execute(
                text(
                    f"GRANT SELECT (id,job_id,organization_id,creator_membership_id) "
                    f"ON metric_plan_records TO {fixture.quoted_role}"
                )
            )
            await session.execute(
                text(
                    f"GRANT SELECT ON metric_plan_records, data_sources, source_grants, "
                    f"source_column_policies, source_catalog_heads, schema_versions, "
                    f"metric_versions, metric_approvals TO {quoted}"
                )
            )
        planner = CandidateMetricPlanner(
            inputs.writes, outcomes, MetricPlanningService(inputs.writes)
        )
        writer = MetricPlanWriter(
            inputs.writes,
            planner,
            MetricPlanEncryptor(CredentialEncryptor(inputs.unwrapper.keys)),
        )
        reader = MetricPlanReader(
            inputs.reads, planner, MetricPlanDecryptor(CredentialDecryptor(inputs.unwrapper))
        )
        yield fixture, inputs, jobs, lease, source, planner, writer, reader


def test_native_plan_staging_encrypts_exact_current_candidate_and_keeps_wrap_role_blind():
    async def run():
        async with staging() as (fixture, inputs, _, lease, _, planner, writer, reader):
            receipt = await writer.create(fixture.identity(), lease)
            payload = await reader.read(fixture.identity(), lease)
            assert payload.matches_current_plan(await planner.plan(fixture.identity(), lease))
            assert payload.status == "requires_execution_gates"
            assert 0 < (receipt.expires_at - receipt.created_at).total_seconds() <= 30
            async with inputs.reads.begin() as session:
                await load_question_owner(session, fixture.identity())
                ciphertext = await session.scalar(
                    select(MetricPlanRecord.ciphertext).where(MetricPlanRecord.id == receipt.id)
                )
                assert b"SELECT" not in ciphertext
            with pytest.raises(DBAPIError):
                async with inputs.writes.begin() as session:
                    await session.execute(select(MetricPlanRecord.ciphertext))
            with pytest.raises(MetricPlanAlreadyStored):
                await writer.create(fixture.identity(), lease)

    asyncio.run(run())


def test_native_staged_plan_rls_requires_both_exact_tenant_and_owner():
    async def run():
        async with staging() as (fixture, inputs, _, lease, _, _, writer, _):
            await writer.create(fixture.identity(), lease)
            for organization, owner, expected in (
                (None, None, 0),
                (fixture.organizations[0], fixture.memberships[0], 1),
                (fixture.organizations[1], fixture.memberships[0], 0),
                (fixture.organizations[0], fixture.memberships[1], 0),
            ):
                async with inputs.reads.begin() as session:
                    if organization is not None:
                        await set_tenant_context(session, organization)
                    if owner is not None:
                        await session.execute(
                            text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                            {"owner": str(owner)},
                        )
                    assert (
                        await session.scalar(select(func.count()).select_from(MetricPlanRecord))
                        == expected
                    )

    asyncio.run(run())


@pytest.mark.parametrize("change", ["foreign", "cancel", "captured_expiry", "query_revoke"])
def test_staged_plan_live_gates_deny_before_key_unwrap(change):
    async def run():
        async with staging() as (fixture, inputs, jobs, lease, source, _, writer, reader):
            await writer.create(fixture.identity(), lease)
            calls = inputs.unwrapper.calls
            identity = fixture.identity()
            if change == "foreign":
                identity = fixture.identity(1)
            if change == "cancel":
                await jobs.cancel(identity, lease.job_id)
            if change == "captured_expiry":
                lease = replace(lease, expires_at=lease.expires_at - timedelta(days=1))
            if change == "query_revoke":
                await SourceGrantService(inputs.writes).change(
                    identity,
                    source,
                    fixture.memberships[0],
                    SourceScope.QUERY_EXECUTE,
                    enabled=False,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )
            with pytest.raises((AccessDenied, StaleJobLease, SourceUnavailable)):
                await reader.read(identity, lease)
            assert inputs.unwrapper.calls == calls

    asyncio.run(run())


def test_query_revocation_after_independent_plan_comparison_still_prevents_release(monkeypatch):
    async def run():
        async with staging() as (fixture, inputs, _, lease, source, planner, writer, reader):
            await writer.create(fixture.identity(), lease)
            original = planner.plan

            async def revoked_after_plan(identity, captured):
                result = await original(identity, captured)
                await SourceGrantService(inputs.writes).change(
                    identity,
                    source,
                    fixture.memberships[0],
                    SourceScope.QUERY_EXECUTE,
                    enabled=False,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )
                return result

            monkeypatch.setattr(planner, "plan", revoked_after_plan)
            with pytest.raises(SourceUnavailable):
                await reader.read(fixture.identity(), lease)

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_native_staged_plans_remain_immutable_even_with_test_privileges(operation):
    async def run():
        async with staging() as (fixture, inputs, _, lease, _, _, writer, _):
            await writer.create(fixture.identity(), lease)
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(
                        f"GRANT SELECT,UPDATE,DELETE,TRUNCATE ON metric_plan_records, "
                        f"query_reservations, source_probe_issued_effects, "
                        f"source_probe_credential_resolutions, source_probe_estimate_records, "
                        f"source_probe_driver_observations, source_cost_authorizations, "
                        f"source_select_issued_effects, source_select_credential_resolutions, "
                        f"source_result_records "
                        f"TO {fixture.quoted_role}"
                    )
                )
            statement = {
                "UPDATE": "UPDATE metric_plan_records SET user_revision=user_revision WHERE false",
                "DELETE": "DELETE FROM metric_plan_records WHERE false",
                "TRUNCATE": "TRUNCATE metric_plan_records, query_reservations, "
                "source_probe_issued_effects, source_probe_credential_resolutions, "
                "source_probe_estimate_records, source_probe_driver_observations, "
                "source_cost_authorizations, source_select_issued_effects, "
                "source_select_credential_resolutions, source_result_records",
            }[operation]
            with pytest.raises(DBAPIError, match="metric plans are immutable"):
                async with inputs.writes.begin() as session:
                    await session.execute(text(statement))

    asyncio.run(run())


@pytest.mark.parametrize("change", ["lease", "grant_revision", "expiry", "catalog"])
def test_raw_insert_cannot_bypass_native_live_lease_or_query_metadata_guards(change):
    async def run():
        async with staging() as (fixture, _, _, lease, _, _, writer, _):
            receipt = await writer.create(fixture.identity(), lease)
            sessions = async_sessionmaker(fixture.engine)
            async with sessions.begin() as session:
                row = await session.scalar(
                    select(MetricPlanRecord).where(MetricPlanRecord.id == receipt.id)
                )
                values = {
                    column.name: getattr(row, column.name)
                    for column in MetricPlanRecord.__table__.columns
                }
            values["id"] = uuid4()
            if change == "lease":
                values["lease_token"] = uuid4()
            if change == "grant_revision":
                values["source_grant_revision"] += 1
            if change == "expiry":
                values["expires_at"] = values["created_at"]
            if change == "catalog":
                values["catalog_version_id"] = uuid4()
            with pytest.raises(DBAPIError, match="metric plan requires"):
                async with sessions.begin() as session:
                    session.add(MetricPlanRecord(**values))
                    await session.flush()

    asyncio.run(run())


@pytest.mark.parametrize("action", [MetricPlanAction.STORED, MetricPlanAction.READ])
def test_deferred_staging_audit_failure_never_releases_a_receipt_or_plaintext(action):
    async def run():
        async with staging() as (fixture, inputs, _, lease, _, _, writer, reader):
            if action == MetricPlanAction.READ:
                await writer.create(fixture.identity(), lease)
            async with deferred_audit_failure(fixture, action):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    if action == MetricPlanAction.STORED:
                        await writer.create(fixture.identity(), lease)
                    else:
                        await reader.read(fixture.identity(), lease)
            async with inputs.reads.begin() as session:
                await load_question_owner(session, fixture.identity())
                count = await session.scalar(select(func.count()).select_from(MetricPlanRecord))
                assert count == (1 if action == MetricPlanAction.READ else 0)

    asyncio.run(run())
