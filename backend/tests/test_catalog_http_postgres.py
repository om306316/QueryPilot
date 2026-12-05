import asyncio
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.api.v1.auth import AuthResources, resources
from backend.app.connectors.catalog_document import CatalogDocumentRejected
from backend.app.main import create_app
from backend.app.security.api_keys import APIKeyService
from backend.app.security.authorization import Permission
from backend.app.security.local_auth import LocalAuthService
from backend.app.security.runtime_role import require_metadata_only_catalog_role
from backend.app.security.source_policy import SourceScope
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_api_keys_postgres import Allow
from backend.tests.test_catalog_http import payload
from backend.tests.test_column_policy_postgres import (
    ALL,
    ONE,
    arguments,
    policy_store,
    prepare,
)
from backend.tests.test_foundation import Readiness, settings
from backend.tests.test_source_store_postgres import store

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


def test_catalog_http_filters_metadata_checks_csrf_revisions_and_never_merges_query_scope() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            policy_store(fixture, services) as (catalogs, policies),
        ):
            source, _, published = await prepare(fixture, services, catalogs)
            config = settings(
                local_auth_enabled=True, auth_origin="https://test", catalog_metadata_enabled=True
            )
            auth_service = LocalAuthService(services.sessions)
            auth = AuthResources(config, auth_service, Allow(), services.sessions)
            app = create_app(config, Readiness(True))
            app.dependency_overrides[resources] = lambda: auth
            app.state.auth = auth
            app.state.catalogs = policies
            tokens = await auth_service.sessions.issue(fixture.identity())
            key = await APIKeyService(services.sessions).create(
                fixture.identity(),
                "Synthetic catalog denial",
                frozenset({Permission.READ_ORGANIZATION}),
            )
            request = payload() | {
                "membership_id": str(fixture.memberships[0]),
                "selection": [
                    {
                        "name": {"schema": row.name.schema, "table": row.name.table},
                        "columns": list(row.columns),
                    }
                    for row in ONE
                ],
                "expected_catalog_version_id": str(published.id),
            }
            path = f"/api/v1/data-sources/{source.id}/catalog"
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url="https://test"
                ) as client:
                    assert (await client.get(path)).status_code == 401
                    client.cookies.set("__Host-qp_access", tokens.access_token)
                    csrf = (await client.get("/api/v1/auth/csrf")).json()["data"]["csrf_token"]
                    headers = {"Origin": "https://test", "X-CSRF-Token": csrf}
                    assert (await client.get(path)).status_code == 403
                    assert (
                        await client.post(path + "/column-policies", json=request)
                    ).status_code == 403
                    denied = await client.post(
                        path + "/column-policies",
                        json=request | {"scope": "query.execute", "secret": "must-not-echo"},
                        headers=headers,
                    )
                    assert denied.status_code == 422 and "must-not-echo" not in denied.text
                    created = await client.post(
                        path + "/column-policies", json=request, headers=headers
                    )
                    assert created.status_code == 200
                    policy = created.json()["data"]
                    assert policy["scope"] == "catalog.read" and policy["revision"] == 1
                    metadata = await client.get(path)
                    assert metadata.status_code == 200
                    value = metadata.json()["data"]
                    assert value["relations"][0]["columns"] == [
                        {"name": "a", "type_name": "bigint", "nullable": False}
                    ]
                    assert value["relations"][0]["primary_key"] == [] and value["references"] == []
                    assert not {"payload", "ciphertext", "credentials", "sql"} & value.keys()
                    assert metadata.headers["cache-control"] == "no-store"
                    assert (
                        await client.post(path + "/column-policies", json=request, headers=headers)
                    ).status_code == 409
                    assert (
                        await client.get(path, headers={"Authorization": f"Bearer {key.secret}"})
                    ).status_code == 401
                    async with httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=app), base_url="https://test"
                    ) as bearer:
                        assert (
                            await bearer.get(
                                path, headers={"Authorization": f"Bearer {key.secret}"}
                            )
                        ).status_code == 403
                    assert (
                        await client.get(f"/api/v1/data-sources/{uuid4()}/catalog")
                    ).status_code == 403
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
                    query_policy = await policies.grant(
                        **arguments(
                            fixture,
                            source,
                            published,
                            scope=SourceScope.QUERY_EXECUTE,
                            selection=ALL,
                        )
                    )
                    assert (
                        await client.delete(
                            path + f"/column-policies/{query_policy.id}?expected_revision=1",
                            headers=headers,
                        )
                    ).status_code == 403
                    deleted = await client.delete(
                        path + f"/column-policies/{policy['id']}?expected_revision=1",
                        headers=headers,
                    )
                    assert deleted.status_code == 200 and deleted.json()["data"]["enabled"] is False
                    assert (await client.get(path)).status_code == 403
                    assert (
                        await client.delete(
                            path + f"/column-policies/{policy['id']}?expected_revision=1",
                            headers=headers,
                        )
                    ).status_code == 409

    asyncio.run(run())


def test_catalog_http_surfaces_corrupt_storage_without_echoing_it(monkeypatch) -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            policy_store(fixture, services) as (catalogs, policies),
        ):
            source, _, published = await prepare(fixture, services, catalogs)
            await policies.grant(**arguments(fixture, source, published))
            config = settings(local_auth_enabled=True, auth_origin="https://test")
            auth_service = LocalAuthService(services.sessions)
            auth = AuthResources(config, auth_service, Allow(), services.sessions)
            app = create_app(config, Readiness(True))
            app.dependency_overrides[resources] = lambda: auth
            app.state.auth = auth
            app.state.catalogs = policies
            tokens = await auth_service.sessions.issue(fixture.identity())
            monkeypatch.setattr(
                policies, "read_metadata", AsyncMock(side_effect=CatalogDocumentRejected())
            )
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url="https://test"
                ) as client:
                    client.cookies.set("__Host-qp_access", tokens.access_token)
                    failed = await client.get(f"/api/v1/data-sources/{source.id}/catalog")
                    assert failed.status_code == 503
                    assert failed.json()["error"]["message"] == "Request rejected."

    asyncio.run(run())


def test_metadata_delivery_startup_rejects_owner_or_ciphertext_reader_role() -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            with pytest.raises(RuntimeError, match="non-owner"):
                await require_metadata_only_catalog_role(fixture.engine)
            engine = services.sessions.kw["bind"]
            await require_metadata_only_catalog_role(engine)
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(
                        f"GRANT SELECT (ciphertext) ON credential_versions TO {fixture.quoted_role}"
                    )
                )
            with pytest.raises(RuntimeError, match="ciphertext reader"):
                await require_metadata_only_catalog_role(engine)

    asyncio.run(run())
