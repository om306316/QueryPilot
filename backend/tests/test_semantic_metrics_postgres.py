import asyncio
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.api.v1.auth import AuthResources, resources
from backend.app.connectors.catalog_document import encode_catalog_document
from backend.app.main import create_app
from backend.app.models import MetricApproval, MetricVersion
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import AccessDenied
from backend.app.security.catalog_columns import RelationColumns
from backend.app.security.local_auth import LocalAuthService
from backend.app.security.source_policy import SourceConflict, SourceScope
from backend.app.services.semantic_metrics import SemanticMetricService
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_api_keys_postgres import Allow
from backend.tests.test_column_policy_postgres import policy_store
from backend.tests.test_foundation import Readiness, settings
from backend.tests.test_schema_catalog_postgres import grant_catalog
from backend.tests.test_semantic_metrics import RELATION, catalog, definition
from backend.tests.test_source_store_postgres import registration, store

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated disposable PostgreSQL database with CREATEROLE"
)
SELECTION = (RelationColumns(RELATION, tuple(c.name for c in catalog().relations[0].columns)),)


@asynccontextmanager
async def metrics():
    async with (
        database() as fixture,
        store(fixture) as services,
        policy_store(fixture, services) as (catalogs, policies),
    ):
        owners = async_sessionmaker(fixture.engine)
        async with owners.begin() as session:
            await session.execute(
                text(
                    "GRANT SELECT, INSERT ON metric_versions, metric_approvals "
                    f"TO {fixture.quoted_role}"
                )
            )
        source = await services.service.register(fixture.identity(), registration())
        fence = await grant_catalog(fixture, services, source.id)
        version = await catalogs.publish(
            fixture.identity(),
            source.id,
            encode_catalog_document(catalog()),
            expected_fence=fence,
            expected_revision=0,
        )
        await policies.grant(
            fixture.identity(),
            source.id,
            fixture.memberships[0],
            SourceScope.CATALOG_READ,
            SELECTION,
            expected_revision=0,
            expected_eligibility_revision=1,
            expected_catalog_version_id=version.id,
        )
        yield (
            fixture,
            services,
            source,
            version,
            SemanticMetricService(services.sessions),
            catalogs,
            policies,
            fence,
        )


def test_metric_drafts_need_exact_approval_and_stale_approval_never_supersedes_newer_version() -> (
    None
):
    async def run() -> None:
        async with metrics() as (fixture, _, source, catalog_version, service, *_):
            first = await service.draft(
                fixture.identity(),
                source.id,
                definition(),
                expected_revision=0,
                expected_catalog_version_id=catalog_version.id,
            )
            with pytest.raises(AccessDenied):
                await service.read(fixture.identity(), source.id, first.key)
            approved = await service.approve(
                fixture.identity(),
                source.id,
                first.key,
                first.id,
                expected_revision=1,
                expected_catalog_version_id=catalog_version.id,
            )
            replay = await service.approve(
                fixture.identity(),
                source.id,
                first.key,
                first.id,
                expected_revision=1,
                expected_catalog_version_id=catalog_version.id,
            )
            assert approved == replay
            assert await service.read(fixture.identity(), source.id, first.key) == approved
            second = await service.draft(
                fixture.identity(),
                source.id,
                definition(description="Explicit revised meaning."),
                expected_revision=1,
                expected_catalog_version_id=catalog_version.id,
            )
            assert await service.read(fixture.identity(), source.id, first.key) == approved
            with pytest.raises(SourceConflict):
                await service.approve(
                    fixture.identity(),
                    source.id,
                    first.key,
                    first.id,
                    expected_revision=1,
                    expected_catalog_version_id=catalog_version.id,
                )
            next_approval = await service.approve(
                fixture.identity(),
                source.id,
                second.key,
                second.id,
                expected_revision=2,
                expected_catalog_version_id=catalog_version.id,
            )
            assert (await service.read(fixture.identity(), source.id, first.key)) == next_approval
            with pytest.raises(AccessDenied):
                await service.read(fixture.identity(1), source.id, first.key)

    asyncio.run(run())


def test_metric_read_rechecks_column_policy_and_catalog_and_never_rebinds_approval() -> None:
    async def run() -> None:
        async with metrics() as (
            fixture,
            _,
            source,
            catalog_version,
            service,
            catalogs,
            policies,
            fence,
        ):
            first = await service.draft(
                fixture.identity(),
                source.id,
                definition(),
                expected_revision=0,
                expected_catalog_version_id=catalog_version.id,
            )
            await service.approve(
                fixture.identity(),
                source.id,
                first.key,
                first.id,
                expected_revision=1,
                expected_catalog_version_id=catalog_version.id,
            )
            await policies.grant(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.CATALOG_READ,
                (RelationColumns(RELATION, ("id",)),),
                expected_revision=1,
                expected_eligibility_revision=1,
                expected_catalog_version_id=catalog_version.id,
            )
            with pytest.raises(AccessDenied):
                await service.read(fixture.identity(), source.id, first.key)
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
                expected_revision=2,
                expected_eligibility_revision=1,
                expected_catalog_version_id=next_catalog.id,
            )
            with pytest.raises(AccessDenied):
                await service.read(fixture.identity(), source.id, first.key)
            with pytest.raises(SourceConflict):
                await service.approve(
                    fixture.identity(),
                    source.id,
                    first.key,
                    first.id,
                    expected_revision=1,
                    expected_catalog_version_id=next_catalog.id,
                )

    asyncio.run(run())


def test_concurrent_metric_drafts_have_one_winner_and_audit_failure_rolls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        async with metrics() as (fixture, _, source, catalog_version, service, *_):
            results = await asyncio.gather(
                *(
                    service.draft(
                        fixture.identity(),
                        source.id,
                        definition(),
                        expected_revision=0,
                        expected_catalog_version_id=catalog_version.id,
                    )
                    for _ in range(2)
                ),
                return_exceptions=True,
            )
            assert sum(isinstance(item, SourceConflict) for item in results) == 1
            owners = async_sessionmaker(fixture.engine)
            with monkeypatch.context() as patch:
                patch.setattr(
                    AuditRepository, "record", AsyncMock(side_effect=RuntimeError("audit"))
                )
                with pytest.raises(RuntimeError, match="audit"):
                    await service.draft(
                        fixture.identity(),
                        source.id,
                        definition(),
                        expected_revision=1,
                        expected_catalog_version_id=catalog_version.id,
                    )
            async with owners.begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(MetricVersion)
                        .where(MetricVersion.source_id == source.id)
                    )
                    == 1
                )
                version_id = await session.scalar(
                    select(MetricVersion.id).where(MetricVersion.source_id == source.id)
                )
            with monkeypatch.context() as patch:
                patch.setattr(
                    AuditRepository, "record", AsyncMock(side_effect=RuntimeError("audit"))
                )
                with pytest.raises(RuntimeError, match="audit"):
                    await service.approve(
                        fixture.identity(),
                        source.id,
                        "captured_revenue",
                        version_id,
                        expected_revision=1,
                        expected_catalog_version_id=catalog_version.id,
                    )
            async with owners.begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(MetricApproval)
                        .where(MetricApproval.source_id == source.id)
                    )
                    == 0
                )

    asyncio.run(run())


def test_metric_database_rejects_history_mutation_and_missing_predecessor() -> None:
    async def run() -> None:
        async with metrics() as (fixture, _, source, catalog_version, service, *_):
            version = await service.draft(
                fixture.identity(),
                source.id,
                definition(),
                expected_revision=0,
                expected_catalog_version_id=catalog_version.id,
            )
            approved = await service.approve(
                fixture.identity(),
                source.id,
                version.key,
                version.id,
                expected_revision=1,
                expected_catalog_version_id=catalog_version.id,
            )
            owners = async_sessionmaker(fixture.engine)
            with pytest.raises(DBAPIError):
                async with owners.begin() as session:
                    await session.execute(
                        update(MetricVersion)
                        .where(MetricVersion.id == version.id)
                        .values(metric_key="changed")
                    )
            with pytest.raises(DBAPIError):
                async with owners.begin() as session:
                    await session.execute(
                        update(MetricApproval)
                        .where(MetricApproval.id == approved.approval_id)
                        .values(version_id=uuid4())
                    )
            with pytest.raises(DBAPIError):
                async with owners.begin() as session:
                    row = await session.get(MetricVersion, version.id)
                    session.add(
                        MetricVersion(
                            id=uuid4(),
                            organization_id=row.organization_id,
                            source_id=row.source_id,
                            catalog_version_id=row.catalog_version_id,
                            creator_membership_id=row.creator_membership_id,
                            user_revision=row.user_revision,
                            membership_revision=row.membership_revision,
                            metric_key=row.metric_key,
                            slot=row.slot,
                            revision=2,
                            previous_revision=None,
                            payload=row.payload,
                            content_sha256=row.content_sha256,
                        )
                    )

    asyncio.run(run())


def test_metric_capacity_is_exactly_twenty_versions_and_thirty_two_source_keys() -> None:
    async def run() -> None:
        async with metrics() as (fixture, _, source, catalog_version, service, *_):
            for expected in range(20):
                receipt = await service.draft(
                    fixture.identity(),
                    source.id,
                    definition(),
                    expected_revision=expected,
                    expected_catalog_version_id=catalog_version.id,
                )
                assert receipt.revision == expected + 1
            with pytest.raises(SourceConflict):
                await service.draft(
                    fixture.identity(),
                    source.id,
                    definition(),
                    expected_revision=20,
                    expected_catalog_version_id=catalog_version.id,
                )
            for number in range(1, 32):
                await service.draft(
                    fixture.identity(),
                    source.id,
                    definition(key=f"metric_{number}"),
                    expected_revision=0,
                    expected_catalog_version_id=catalog_version.id,
                )
            with pytest.raises(SourceConflict):
                await service.draft(
                    fixture.identity(),
                    source.id,
                    definition(key="over_capacity"),
                    expected_revision=0,
                    expected_catalog_version_id=catalog_version.id,
                )

    asyncio.run(run())


def test_metric_http_preserves_csrf_approval_and_no_execution_contract() -> None:
    async def run() -> None:
        async with metrics() as (fixture, services, source, catalog_version, service, *_):
            config = settings(local_auth_enabled=True, auth_origin="https://test")
            auth_service = LocalAuthService(services.sessions)
            auth = AuthResources(config, auth_service, Allow(), services.sessions)
            app = create_app(config, Readiness(True))
            app.state.auth = auth
            app.state.semantic_metrics = service
            app.dependency_overrides[resources] = lambda: auth
            tokens = await auth_service.sessions.issue(fixture.identity())
            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url="https://test"
                ) as client,
            ):
                client.cookies.set("__Host-qp_access", tokens.access_token)
                csrf = (await client.get("/api/v1/auth/csrf")).json()["data"]["csrf_token"]
                headers = {"Origin": "https://test", "X-CSRF-Token": csrf}
                path = f"/api/v1/data-sources/{source.id}/metrics"
                body = {
                    "definition": definition().model_dump(mode="json", by_alias=True),
                    "expected_revision": 0,
                    "expected_catalog_version_id": str(catalog_version.id),
                }
                assert (await client.post(path, json=body)).status_code == 403
                assert (
                    await client.post(path, json=body | {"sql": "SELECT 1"}, headers=headers)
                ).status_code == 422
                response = await client.post(path, json=body, headers=headers)
                assert response.status_code == 201
                version = response.json()["data"]
                assert version["state"] == "draft"
                assert (await client.get(path + "/captured_revenue")).status_code == 403
                approved = await client.post(
                    path + f"/captured_revenue/versions/{version['id']}/approve",
                    json={
                        "expected_revision": 1,
                        "expected_catalog_version_id": str(catalog_version.id),
                    },
                    headers=headers,
                )
                assert approved.status_code == 200
                read = await client.get(path + "/captured_revenue")
                assert read.status_code == 200 and read.headers["cache-control"] == "no-store"
                assert read.json()["data"] == approved.json()["data"]
                assert UUID(read.json()["data"]["version"]["id"]) == UUID(version["id"])
                assert "sql" not in read.json()["data"]
                assert (await client.get("/api/v1/platform")).json()["data"][
                    "analytics_available"
                ] is False

    asyncio.run(run())
