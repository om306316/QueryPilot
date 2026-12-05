import asyncio
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.api.v1.auth import AuthResources, resources
from backend.app.api.v1.intake_requests import IntakeResources
from backend.app.main import create_app
from backend.app.security.authorization import AccessDenied
from backend.app.security.local_auth import LocalAuthService
from backend.app.security.runtime_role import require_intake_metadata_role
from backend.app.services.intake_inventory import IntakeInventory
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_analysis_jobs_postgres import control
from backend.tests.test_analysis_questions_postgres import questions
from backend.tests.test_analysis_requests_postgres import PAYLOAD, registry
from backend.tests.test_api_keys_postgres import Allow
from backend.tests.test_foundation import Readiness, settings

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


async def metadata_grants(fixture):
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(text(f"REVOKE SELECT ON analysis_jobs FROM {fixture.quoted_role}"))
        await session.execute(
            text(
                "GRANT SELECT (id, organization_id, creator_membership_id, status, revision, "
                "created_at, deadline_at, lease_expires_at, finished_at, reason, max_model_calls, "
                f"max_reported_tokens) ON analysis_jobs TO {fixture.quoted_role}"
            )
        )


def test_intake_http_registration_is_owned_idempotent_and_does_not_enqueue_or_unwrap() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            requests = await registry(fixture, services.writes)
            await metadata_grants(fixture)
            question = await services.writer.create(fixture.identity(), PAYLOAD)
            config = settings(local_auth_enabled=True, auth_origin="https://test")
            auth_service = LocalAuthService(services.writes)
            auth = AuthResources(config, auth_service, Allow(), services.writes)
            app = create_app(config, Readiness(True))
            app.state.auth = auth
            app.state.intake = IntakeResources(requests, IntakeInventory(services.writes))
            app.dependency_overrides[resources] = lambda: auth
            tokens = await auth_service.sessions.issue(fixture.identity())
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url="https://test"
                ) as client:
                    client.cookies.set("__Host-qp_access", tokens.access_token)
                    csrf = (await client.get("/api/v1/auth/csrf")).json()["data"]["csrf_token"]
                    headers = {"Origin": "https://test", "X-CSRF-Token": csrf}
                    path = f"/api/v1/questions/{question.id}/requests"
                    assert (await client.post(path)).status_code == 403
                    first = await client.post(path, headers=headers)
                    second = await client.post(path, headers=headers)
                    assert first.status_code == second.status_code == 200
                    assert first.json()["data"] == second.json()["data"]
                    receipt = first.json()["data"]
                    result = await client.get(f"/api/v1/intake-requests/{receipt['id']}")
                    assert result.status_code == 200
                    assert result.json()["data"] == {"request": receipt, "job": None}
                    assert result.headers["cache-control"] == "no-store"
                    assert PAYLOAD.question not in result.text
                    assert "lease_token" not in result.text
                    assert (
                        await client.get(f"/api/v1/intake-requests/{uuid4()}")
                    ).status_code == 403
                    assert (
                        await client.post(
                            f"/api/v1/intake-requests/{receipt['id']}/claim", headers=headers
                        )
                    ).status_code == 404
                    assert services.unwrapper.calls == 0
                    foreign = await auth_service.sessions.issue(fixture.identity(1))
                    client.cookies.set("__Host-qp_access", foreign.access_token)
                    assert (
                        await client.get(f"/api/v1/intake-requests/{receipt['id']}")
                    ).status_code == 403

    asyncio.run(run())


def test_intake_inventory_reads_actual_job_metadata_without_lease_token_privilege() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            requests = await registry(fixture, services.writes)
            question = await services.writer.create(fixture.identity(), PAYLOAD)
            receipt = await requests.register(fixture.identity(), question.id)
            jobs = await control(fixture, services)
            snapshot = await jobs.enqueue(fixture.identity(), receipt.id)
            await metadata_grants(fixture)
            value = await IntakeInventory(services.writes).get(fixture.identity(), receipt.id)
            assert value.request == receipt and value.job == snapshot
            assert not hasattr(value.job, "token")
            assert services.unwrapper.calls == 0
            with pytest.raises(AccessDenied):
                await IntakeInventory(services.writes).get(fixture.identity(1), receipt.id)

    asyncio.run(run())


def test_intake_startup_rejects_worker_and_question_reader_privileges() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            await metadata_grants(fixture)
            engine = services.writes.kw["bind"]
            await require_intake_metadata_role(engine)
            with pytest.raises(RuntimeError, match="non-owner"):
                await require_intake_metadata_role(fixture.engine)
            owners = async_sessionmaker(fixture.engine)
            async with owners.begin() as session:
                await session.execute(
                    text(f"GRANT SELECT (lease_token) ON analysis_jobs TO {fixture.quoted_role}")
                )
            with pytest.raises(RuntimeError, match="worker lease"):
                await require_intake_metadata_role(engine)
            async with owners.begin() as session:
                await session.execute(
                    text(f"REVOKE SELECT (lease_token) ON analysis_jobs FROM {fixture.quoted_role}")
                )
                await session.execute(
                    text(f"GRANT UPDATE (status) ON analysis_jobs TO {fixture.quoted_role}")
                )
            with pytest.raises(RuntimeError, match="worker lease"):
                await require_intake_metadata_role(engine)
            async with owners.begin() as session:
                await session.execute(
                    text(f"REVOKE UPDATE (status) ON analysis_jobs FROM {fixture.quoted_role}")
                )
                await session.execute(
                    text(
                        f"GRANT SELECT (ciphertext) ON analysis_questions TO {fixture.quoted_role}"
                    )
                )
            with pytest.raises(RuntimeError, match="ciphertext reader"):
                await require_intake_metadata_role(engine)

    asyncio.run(run())
