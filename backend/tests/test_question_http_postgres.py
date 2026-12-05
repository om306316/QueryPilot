import asyncio
from unittest.mock import AsyncMock, patch
from uuid import UUID

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.api.v1.auth import AuthResources, resources
from backend.app.main import create_app
from backend.app.security.analysis_questions import (
    QuestionCapacityExceeded,
    QuestionProtectionError,
)
from backend.app.security.api_keys import APIKeyService
from backend.app.security.authorization import Permission
from backend.app.security.local_auth import LocalAuthService
from backend.app.security.runtime_role import require_question_writer_role
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_analysis_questions_postgres import questions
from backend.tests.test_api_keys_postgres import Allow
from backend.tests.test_foundation import Readiness, settings

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


def test_question_submission_http_is_protected_audited_and_returns_only_storage_receipt() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            config = settings(local_auth_enabled=True, auth_origin="https://test")
            service = LocalAuthService(services.writes)
            auth = AuthResources(config, service, Allow(), services.writes)
            app = create_app(config, Readiness(True))
            app.state.auth = auth
            app.state.question_writer = services.writer
            app.dependency_overrides[resources] = lambda: auth
            tokens = await service.sessions.issue(fixture.identity())
            secret = "Synthetic question must not echo to receipts."
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url="https://test"
                ) as client:
                    client.cookies.set("__Host-qp_access", tokens.access_token)
                    csrf = (await client.get("/api/v1/auth/csrf")).json()["data"]["csrf_token"]
                    headers = {"Origin": "https://test", "X-CSRF-Token": csrf}
                    assert (
                        await client.post("/api/v1/questions", json={"question": secret})
                    ).status_code == 403
                    invalid = await client.post(
                        "/api/v1/questions",
                        json={"question": secret, "source_id": "not-supported"},
                        headers=headers,
                    )
                    assert invalid.status_code == 422 and secret not in invalid.text
                    created = await client.post(
                        "/api/v1/questions", json={"question": secret}, headers=headers
                    )
                    assert created.status_code == 201 and secret not in created.text
                    receipt = created.json()["data"]
                    assert set(receipt) == {"id", "created_at", "state"}
                    assert receipt["state"] == "stored_only"
                    assert created.headers["cache-control"] == "no-store"
                    restored = await services.reader.read(fixture.identity(), UUID(receipt["id"]))
                    assert restored.question == secret and services.unwrapper.calls == 1
                    assert (await client.get("/api/v1/platform")).json()["data"][
                        "analytics_available"
                    ] is False
                    for error, status in (
                        (QuestionCapacityExceeded(), 409),
                        (QuestionProtectionError(), 503),
                    ):
                        with patch.object(services.writer, "create", AsyncMock(side_effect=error)):
                            failed = await client.post(
                                "/api/v1/questions", json={"question": secret}, headers=headers
                            )
                            assert failed.status_code == status and secret not in failed.text
                    key = await APIKeyService(services.writes).create(
                        fixture.identity(),
                        "Synthetic question denial",
                        frozenset({Permission.READ_ORGANIZATION}),
                    )
                    async with httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=app), base_url="https://test"
                    ) as bearer:
                        csrf2 = (await bearer.get("/api/v1/auth/csrf")).json()["data"]["csrf_token"]
                        denied = await bearer.post(
                            "/api/v1/questions",
                            json={"question": secret},
                            headers={
                                "Origin": "https://test",
                                "X-CSRF-Token": csrf2,
                                "Authorization": f"Bearer {key.secret}",
                            },
                        )
                        assert denied.status_code == 403

    asyncio.run(run())


def test_question_writer_startup_rejects_owner_and_ciphertext_readers() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            with pytest.raises(RuntimeError, match="non-owner"):
                await require_question_writer_role(fixture.engine)
            engine = services.writes.kw["bind"]
            await require_question_writer_role(engine)
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(
                        f"GRANT SELECT (ciphertext) ON analysis_questions TO {fixture.quoted_role}"
                    )
                )
            with pytest.raises(RuntimeError, match="ciphertext reader"):
                await require_question_writer_role(engine)

    asyncio.run(run())
