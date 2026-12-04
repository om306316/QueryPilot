import asyncio
from unittest.mock import AsyncMock

import httpx
import pytest

from backend.app.api.v1.auth import AuthResources, resources
from backend.app.connectors.credentials import CredentialEncryptor, CredentialProtectionError
from backend.app.main import create_app
from backend.app.security.api_keys import APIKeyService
from backend.app.security.authorization import Permission
from backend.app.security.local_auth import LocalAuthService
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_api_keys_postgres import Allow
from backend.tests.test_foundation import Readiness, settings
from backend.tests.test_source_store_postgres import registration, store

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


def test_real_source_http_is_revision_checked_tenant_scoped_and_never_echoes_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            config = settings(local_auth_enabled=True, auth_origin="https://test")
            service = LocalAuthService(services.sessions)
            auth = AuthResources(config, service, Allow(), services.sessions)
            app = create_app(config, Readiness(True))
            app.dependency_overrides[resources] = lambda: auth
            app.state.sources = services.service
            app.state.auth = auth
            tokens = await service.sessions.issue(fixture.identity())
            foreign = await services.service.register(fixture.identity(1), registration())
            limited = await APIKeyService(services.sessions).create(
                fixture.identity(),
                "Synthetic source denial",
                frozenset({Permission.READ_ORGANIZATION}),
            )
            definition = registration()
            payload = definition.model_dump(exclude={"credentials"})
            payload["credentials"] = {
                "username": definition.credentials.username.get_secret_value(),
                "password": definition.credentials.password.get_secret_value(),
            }
            secret = payload["credentials"]["password"]
            async with app.router.lifespan_context(app):
                transport = httpx.ASGITransport(app=app)
                async with (
                    httpx.AsyncClient(transport=transport, base_url="https://test") as admin,
                    httpx.AsyncClient(transport=transport, base_url="https://test") as reader,
                ):
                    admin.cookies.set("__Host-qp_access", tokens.access_token)
                    csrf = (await admin.get("/api/v1/auth/csrf")).json()["data"]["csrf_token"]
                    headers = {"Origin": "https://test", "X-CSRF-Token": csrf}
                    assert (await admin.get("/api/v1/platform")).json()["data"][
                        "source_registration_available"
                    ] is True
                    assert (
                        await admin.post("/api/v1/data-sources", json=payload)
                    ).status_code == 403
                    invalid = await admin.post(
                        "/api/v1/data-sources", json={**payload, "options": secret}, headers=headers
                    )
                    assert invalid.status_code == 422 and secret not in invalid.text
                    rejected = await admin.post(
                        "/api/v1/data-sources",
                        json={**payload, "host": "not-allowed.example.com"},
                        headers=headers,
                    )
                    assert rejected.status_code == 403 and secret not in rejected.text
                    created = await admin.post(
                        "/api/v1/data-sources", json=payload, headers=headers
                    )
                    assert created.status_code == 201
                    assert secret not in created.text and "username" not in created.text
                    source = created.json()["data"]
                    assert source["connection_state"] == "unverified"
                    assert (
                        not {"host", "database_name", "ciphertext", "wrapped_key", "nonce"}
                        & source.keys()
                    )
                    path = f"/api/v1/data-sources/{source['id']}"
                    grant_payload = {
                        "membership_id": str(fixture.memberships[0]),
                        "scope": "catalog.read",
                        "enabled": True,
                        "expected_revision": 0,
                        "expected_membership_revision": 1,
                        "expected_source_revision": 1,
                    }
                    assert (
                        await admin.post(path + "/grants", json=grant_payload)
                    ).status_code == 403
                    granted = await admin.post(
                        path + "/grants",
                        json=grant_payload,
                        headers=headers,
                    )
                    assert granted.status_code == 200 and secret not in granted.text
                    assert granted.json()["data"]["scope"] == "catalog.read"
                    assert (await admin.get(path + "/grants")).json()["data"]["items"] == [
                        granted.json()["data"],
                    ]
                    assert (
                        await admin.post(path + "/grants", json=grant_payload, headers=headers)
                    ).status_code == 409
                    listing = await admin.get("/api/v1/data-sources")
                    assert listing.json()["data"]["items"] == [source]
                    assert (
                        await admin.delete(
                            f"/api/v1/data-sources/{foreign.id}?expected_revision=1",
                            headers=headers,
                        )
                    ).status_code == 403
                    bearer = {"Authorization": f"Bearer {limited.secret}"}
                    assert (await reader.get(path + "/grants", headers=bearer)).status_code == 403
                    assert (
                        await reader.get("/api/v1/data-sources", headers=bearer)
                    ).status_code == 403
                    rotated = await admin.post(
                        path + "/credentials",
                        json={"expected_revision": 1, "credentials": payload["credentials"]},
                        headers=headers,
                    )
                    assert rotated.status_code == 200 and secret not in rotated.text
                    assert rotated.json()["data"]["revision"] == 2
                    assert (
                        await admin.post(
                            path + "/credentials",
                            json={"expected_revision": 1, "credentials": payload["credentials"]},
                            headers=headers,
                        )
                    ).status_code == 409
                    with monkeypatch.context() as patch:
                        patch.setattr(
                            CredentialEncryptor,
                            "encrypt",
                            AsyncMock(side_effect=CredentialProtectionError()),
                        )
                        failed = await admin.post(
                            path + "/credentials",
                            json={"expected_revision": 2, "credentials": payload["credentials"]},
                            headers=headers,
                        )
                        assert failed.status_code == 503 and secret not in failed.text
                    revoked = await admin.delete(path + "?expected_revision=2", headers=headers)
                    assert revoked.status_code == 200
                    assert revoked.json()["data"]["revoked_at"] is not None
                    assert (
                        await admin.post(
                            path + "/credentials",
                            json={"expected_revision": 3, "credentials": payload["credentials"]},
                            headers=headers,
                        )
                    ).status_code == 403

    asyncio.run(run())
