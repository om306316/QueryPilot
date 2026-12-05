import asyncio
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.connectors.catalog_document import encode_catalog_document
from backend.app.models.tenancy import AuditEvent
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import AccessDenied
from backend.app.security.catalog_columns import RelationColumns
from backend.app.security.source_policy import SourceAction, SourceConflict, SourceScope
from backend.app.services.metric_plans import MetricPlanningService
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_semantic_metrics import RELATION, catalog, definition
from backend.tests.test_semantic_metrics_postgres import SELECTION, metrics

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


async def approved(fixture, source, catalog, service):
    receipt = await service.draft(
        fixture.identity(),
        source.id,
        definition(),
        expected_revision=0,
        expected_catalog_version_id=catalog.id,
    )
    await service.approve(
        fixture.identity(),
        source.id,
        receipt.key,
        receipt.id,
        expected_revision=1,
        expected_catalog_version_id=catalog.id,
    )
    return receipt


def test_metric_planning_requires_independent_query_grant_and_exact_query_column_policy() -> None:
    async def run() -> None:
        async with metrics() as (
            fixture,
            services,
            source,
            catalog_version,
            service,
            catalogs,
            policies,
            fence,
        ):
            receipt = await approved(fixture, source, catalog_version, service)
            planner = MetricPlanningService(services.sessions)
            arguments = dict(
                expected_metric_version_id=receipt.id,
                reference_clock=datetime(2026, 4, 1, tzinfo=UTC),
                timezone="UTC",
            )
            with pytest.raises(AccessDenied):
                await planner.plan(fixture.identity(), source.id, receipt.key, **arguments)
            await SourceGrantService(services.sessions).change(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.QUERY_EXECUTE,
                enabled=True,
                expected_revision=0,
                expected_membership_revision=1,
                expected_source_revision=1,
            )
            with pytest.raises(AccessDenied):
                await planner.plan(fixture.identity(), source.id, receipt.key, **arguments)
            await policies.grant(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.QUERY_EXECUTE,
                (RelationColumns(RELATION, ("id",)),),
                expected_revision=0,
                expected_eligibility_revision=1,
                expected_catalog_version_id=catalog_version.id,
            )
            with pytest.raises(AccessDenied):
                await planner.plan(fixture.identity(), source.id, receipt.key, **arguments)
            policy = await policies.grant(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.QUERY_EXECUTE,
                SELECTION,
                expected_revision=1,
                expected_eligibility_revision=1,
                expected_catalog_version_id=catalog_version.id,
            )
            plan = await planner.plan(fixture.identity(), source.id, receipt.key, **arguments)
            assert len(plan.queries) == 2 and plan.metric_version_id == receipt.id
            assert plan.column_policy.id == policy.id and plan.column_policy.revision == 2
            assert plan.source_fence.grant.scope == SourceScope.QUERY_EXECUTE
            assert plan.status == "requires_execution_gates"
            assert all(
                query.admission.status == "requires_execution_gates" for query in plan.queries
            )
            assert all(
                query.admission.schema_version_id == catalog_version.id for query in plan.queries
            )
            assert (
                len(
                    (
                        await planner.plan(
                            fixture.identity(),
                            source.id,
                            receipt.key,
                            **arguments,
                            months=6,
                        )
                    ).queries
                )
                == 6
            )
            owners = async_sessionmaker(fixture.engine)
            async with owners.begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(AuditEvent)
                        .where(
                            AuditEvent.resource_id == receipt.id,
                            AuditEvent.action == SourceAction.METRIC_PLANNED.value,
                        )
                    )
                    == 2
                )
            with pytest.raises(SourceConflict):
                await planner.plan(
                    fixture.identity(),
                    source.id,
                    receipt.key,
                    **(arguments | {"expected_metric_version_id": uuid4()}),
                )
            with pytest.raises(AccessDenied):
                await planner.plan(fixture.identity(1), source.id, receipt.key, **arguments)
            newer = await service.draft(
                fixture.identity(),
                source.id,
                definition(description="Explicit revision."),
                expected_revision=1,
                expected_catalog_version_id=catalog_version.id,
            )
            await service.approve(
                fixture.identity(),
                source.id,
                newer.key,
                newer.id,
                expected_revision=2,
                expected_catalog_version_id=catalog_version.id,
            )
            with pytest.raises(SourceConflict):
                await planner.plan(fixture.identity(), source.id, receipt.key, **arguments)
            arguments["expected_metric_version_id"] = newer.id
            await policies.revoke(
                fixture.identity(),
                source.id,
                policy.id,
                expected_revision=2,
                expected_scope=SourceScope.QUERY_EXECUTE,
            )
            with pytest.raises(AccessDenied):
                await planner.plan(fixture.identity(), source.id, receipt.key, **arguments)
            await policies.grant(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.QUERY_EXECUTE,
                SELECTION,
                expected_revision=3,
                expected_eligibility_revision=1,
                expected_catalog_version_id=catalog_version.id,
            )
            await SourceGrantService(services.sessions).change(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.QUERY_EXECUTE,
                enabled=True,
                expected_revision=1,
                expected_membership_revision=1,
                expected_source_revision=1,
            )
            with pytest.raises(AccessDenied):
                await planner.plan(fixture.identity(), source.id, receipt.key, **arguments)
            await policies.grant(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.QUERY_EXECUTE,
                SELECTION,
                expected_revision=4,
                expected_eligibility_revision=2,
                expected_catalog_version_id=catalog_version.id,
            )
            await planner.plan(fixture.identity(), source.id, receipt.key, **arguments)
            next_catalog = await catalogs.publish(
                fixture.identity(),
                source.id,
                encode_catalog_document(catalog()),
                expected_fence=fence,
                expected_revision=1,
            )
            await policies.grant(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.CATALOG_READ,
                SELECTION,
                expected_revision=1,
                expected_eligibility_revision=1,
                expected_catalog_version_id=next_catalog.id,
            )
            with pytest.raises(AccessDenied):
                await planner.plan(fixture.identity(), source.id, receipt.key, **arguments)

    asyncio.run(run())


def test_metric_planning_releases_no_sql_if_its_audit_transaction_fails(monkeypatch) -> None:
    async def run() -> None:
        async with metrics() as (fixture, services, source, catalog, service, _, policies, _):
            receipt = await approved(fixture, source, catalog, service)
            await SourceGrantService(services.sessions).change(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.QUERY_EXECUTE,
                enabled=True,
                expected_revision=0,
                expected_membership_revision=1,
                expected_source_revision=1,
            )
            await policies.grant(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.QUERY_EXECUTE,
                SELECTION,
                expected_revision=0,
                expected_eligibility_revision=1,
                expected_catalog_version_id=catalog.id,
            )
            original = AuditRepository.record

            async def fail_after_flush(self, *args, **kwargs):
                await original(self, *args, **kwargs)
                raise RuntimeError("audit")

            with monkeypatch.context() as patch:
                patch.setattr(AuditRepository, "record", fail_after_flush)
                with pytest.raises(RuntimeError, match="audit"):
                    await MetricPlanningService(services.sessions).plan(
                        fixture.identity(),
                        source.id,
                        receipt.key,
                        expected_metric_version_id=receipt.id,
                        reference_clock=datetime(2026, 4, 1, tzinfo=UTC),
                        timezone="UTC",
                    )
            owners = async_sessionmaker(fixture.engine)
            async with owners.begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(AuditEvent)
                        .where(
                            AuditEvent.resource_id == receipt.id,
                            AuditEvent.action == SourceAction.METRIC_PLANNED.value,
                        )
                    )
                    == 0
                )

    asyncio.run(run())
