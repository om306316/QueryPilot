"""Disposable CI fixture only; never an onboarding or catalog-discovery command."""

import argparse
import asyncio
import json
import secrets
from dataclasses import asdict, dataclass
from uuid import UUID, uuid4

from pydantic import SecretBytes
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.connectors.catalog_document import encode_catalog_document
from backend.app.connectors.credentials import CredentialEncryptor, DevelopmentKeyManager
from backend.app.connectors.postgres_catalog import (
    DiscoveredCatalog,
    DiscoveredColumn,
    DiscoveredRelation,
    RelationName,
)
from backend.app.core.config import Settings, get_settings
from backend.app.core.database import create_database
from backend.app.security.catalog_columns import RelationColumns
from backend.app.security.local_auth import LocalAuthService
from backend.app.security.source_policy import SourceScope
from backend.app.security.tenant_scope import load_tenant_access
from backend.app.services.column_policy import ColumnPolicyService
from backend.app.services.schema_catalog import SchemaCatalogService
from backend.app.services.source_credentials import (
    PostgresCredentials,
    PostgresSourceRegistration,
    SourceCredentialService,
)
from backend.app.services.source_grants import SourceGrantService

SYNTHETIC_PASSWORD = "synthetic catalog browser acceptance password"


@dataclass(frozen=True)
class BrowserCatalogFixture:
    email: str
    organization_id: UUID
    source_id: UUID
    metric_source_id: UUID
    metric_catalog_version_id: UUID


async def seed(
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    *,
    confirm_disposable: bool,
) -> BrowserCatalogFixture:
    if settings.environment != "test" or confirm_disposable is not True:
        raise RuntimeError(
            "Catalog browser seeding requires an explicitly disposable test database"
        )
    auth = LocalAuthService(sessions)
    email = f"synthetic-catalog-{uuid4().hex}@example.com"
    tokens = await auth.register(email, SYNTHETIC_PASSWORD, "Synthetic catalog browser workspace")
    identity = await auth.sessions.authenticate(tokens.access_token)
    async with sessions.begin() as session:
        access = await load_tenant_access(session, identity)
    keys = DevelopmentKeyManager(
        {"browser-fixture": SecretBytes(secrets.token_bytes(32))},
        "browser-fixture",
        environment="test",
    )
    sources = SourceCredentialService(
        sessions,
        CredentialEncryptor(keys),
        allowed_endpoints=frozenset({("db.example.com", 5432)}),
    )
    registration = PostgresSourceRegistration(
        name="Synthetic catalog browser source",
        host="db.example.com",
        port=5432,
        database_name="synthetic",
        credentials=PostgresCredentials(
            username="synthetic_unused_reader",
            password="synthetic_unused_password",
        ),
    )
    source = await sources.register(identity, registration)
    grants = SourceGrantService(sessions)
    await grants.change(
        identity,
        source.id,
        access.membership_id,
        SourceScope.CATALOG_READ,
        enabled=True,
        expected_revision=0,
        expected_membership_revision=1,
        expected_source_revision=1,
    )
    fence = await grants.authorize(identity, source.id, SourceScope.CATALOG_READ)
    relation = RelationName("commerce", "orders")
    value = encode_catalog_document(
        DiscoveredCatalog(
            (
                DiscoveredRelation(
                    relation,
                    (
                        DiscoveredColumn("id", "bigint", False),
                        DiscoveredColumn("private_notes", "text", True),
                    ),
                    ("id",),
                ),
            ),
            (),
        )
    )
    published = await SchemaCatalogService(sessions).publish(
        identity,
        source.id,
        value,
        expected_fence=fence,
        expected_revision=0,
    )
    await ColumnPolicyService(sessions).grant(
        identity,
        source.id,
        access.membership_id,
        SourceScope.CATALOG_READ,
        (RelationColumns(relation, ("id",)),),
        expected_revision=0,
        expected_eligibility_revision=1,
        expected_catalog_version_id=published.id,
    )
    metric_source = await sources.register(
        identity, registration.model_copy(update={"name": "Synthetic metric browser source"})
    )
    await grants.change(
        identity,
        metric_source.id,
        access.membership_id,
        SourceScope.CATALOG_READ,
        enabled=True,
        expected_revision=0,
        expected_membership_revision=1,
        expected_source_revision=1,
    )
    metric_fence = await grants.authorize(identity, metric_source.id, SourceScope.CATALOG_READ)
    metric_relation = RelationName("ledger", "entries")
    metric_columns = (
        DiscoveredColumn("id", "bigint", False),
        DiscoveredColumn("event_time", "timestamp with time zone", False),
        DiscoveredColumn("amount", "numeric(18,2)", False),
        DiscoveredColumn("currency", "text", False),
        DiscoveredColumn("status", "text", False),
        DiscoveredColumn("region", "text", False),
    )
    metric_version = await SchemaCatalogService(sessions).publish(
        identity,
        metric_source.id,
        encode_catalog_document(
            DiscoveredCatalog((DiscoveredRelation(metric_relation, metric_columns, ("id",)),), ())
        ),
        expected_fence=metric_fence,
        expected_revision=0,
    )
    await ColumnPolicyService(sessions).grant(
        identity,
        metric_source.id,
        access.membership_id,
        SourceScope.CATALOG_READ,
        (RelationColumns(metric_relation, tuple(column.name for column in metric_columns)),),
        expected_revision=0,
        expected_eligibility_revision=1,
        expected_catalog_version_id=metric_version.id,
    )
    return BrowserCatalogFixture(
        email, identity.organization_id, source.id, metric_source.id, metric_version.id
    )


async def run(confirm_disposable: bool) -> None:
    settings = get_settings()
    if settings.environment != "test" or confirm_disposable is not True:
        raise RuntimeError(
            "Catalog browser seeding requires an explicitly disposable test database"
        )
    engine = create_database(settings)
    try:
        fixture = await seed(
            settings,
            async_sessionmaker(engine, expire_on_commit=False),
            confirm_disposable=confirm_disposable,
        )
        print(json.dumps(asdict(fixture), default=str))
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-disposable-database", action="store_true")
    arguments = parser.parse_args()
    asyncio.run(run(arguments.confirm_disposable_database))


if __name__ == "__main__":
    main()
