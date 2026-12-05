import asyncio

import pytest
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.models import AuthSession
from backend.app.security.authorization import AccessDenied
from backend.app.security.local_auth import LocalAuthService
from backend.app.security.source_policy import SourceScope
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_column_policy_postgres import policy_store
from backend.tests.test_foundation import settings
from backend.tests.test_source_store_postgres import store
from infrastructure.scripts.seed_catalog_browser import SYNTHETIC_PASSWORD, seed

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


def test_disposable_fixture_uses_real_auth_and_explicit_column_policy_without_query_grants() -> (
    None
):
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            policy_store(fixture, services) as (_, policies),
        ):
            value = await seed(settings(), services.sessions, confirm_disposable=True)
            try:
                auth = LocalAuthService(services.sessions)
                tokens = await auth.login(value.email, SYNTHETIC_PASSWORD, value.organization_id)
                identity = await auth.sessions.authenticate(tokens.access_token)
                metadata = await policies.read_metadata(identity, value.source_id)
                assert [row.name for row in metadata.relations[0].columns] == ["id"]
                assert metadata.relations[0].primary_key == ("id",)
                metric_metadata = await policies.read_metadata(identity, value.metric_source_id)
                assert [column.name for column in metric_metadata.relations[0].columns] == [
                    "id",
                    "event_time",
                    "amount",
                    "currency",
                    "status",
                    "region",
                ]
                with pytest.raises(AccessDenied):
                    await SourceGrantService(services.sessions).authorize(
                        identity, value.source_id, SourceScope.QUERY_EXECUTE
                    )
                with pytest.raises(AccessDenied):
                    await SourceGrantService(services.sessions).authorize(
                        identity, value.metric_source_id, SourceScope.QUERY_EXECUTE
                    )
            finally:
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        delete(AuthSession).where(
                            AuthSession.organization_id == value.organization_id
                        )
                    )

    asyncio.run(run())
