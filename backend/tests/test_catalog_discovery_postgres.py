import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from pydantic import SecretBytes
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.connectors.catalog_document import (
    CatalogDocumentRejected,
    decode_catalog_document,
    encode_catalog_document,
)
from backend.app.connectors.credentials import CredentialProtectionError
from backend.app.connectors.postgres_catalog import (
    RelationName,
    SourceCatalogRejected,
    SourceCatalogUnavailable,
)
from backend.app.models import AuditEvent, DataSource, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_policy import (
    SourceAction,
    SourceConflict,
    SourceScope,
    SourceUnavailable,
)
from backend.app.services.catalog_discovery import CatalogDiscovery
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_schema_catalog_postgres import (
    catalog_store,
    counts,
    document,
    grant_catalog,
)
from backend.tests.test_source_store_postgres import registration, store

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


@asynccontextmanager
async def reader_sessions(fixture):
    assert DATABASE_URL is not None
    role = f"qp_catalog_reader_{uuid4().hex}"
    quoted = fixture.engine.dialect.identifier_preparer.quote(role)
    owners = async_sessionmaker(fixture.engine)
    async with owners.begin() as session:
        await session.execute(text(f"CREATE ROLE {quoted} NOLOGIN NOSUPERUSER NOBYPASSRLS"))
        await session.execute(text(f"GRANT USAGE ON SCHEMA public TO {quoted}"))
        await session.execute(
            text(
                "GRANT SELECT ON users, organizations, memberships, data_sources, source_grants, "
                f"credential_versions TO {quoted}"
            )
        )
        await session.execute(text(f"GRANT UPDATE (name) ON organizations TO {quoted}"))
        await session.execute(text(f"GRANT INSERT ON audit_events TO {quoted}"))
    engine = create_async_engine(
        DATABASE_URL,
        hide_parameters=True,
        pool_size=1,
        max_overflow=0,
        connect_args={"server_settings": {"role": role}},
    )
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()
        async with owners.begin() as session:
            await session.execute(text(f"DROP OWNED BY {quoted}"))
            await session.execute(text(f"DROP ROLE {quoted}"))


def selection():
    return (RelationName("commerce", "orders"),)


async def resolutions(fixture) -> int:
    async with async_sessionmaker(fixture.engine).begin() as session:
        return len(
            list(
                await session.scalars(
                    select(AuditEvent.id).where(
                        AuditEvent.organization_id == fixture.organizations[0],
                        AuditEvent.action == SourceAction.CREDENTIAL_RESOLVED,
                    )
                )
            )
        )


def test_discovery_uses_exact_credentials_separate_roles_and_returns_only_receipt() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as publisher,
            reader_sessions(fixture) as readers,
        ):
            source = await services.service.register(fixture.identity(), registration())
            await grant_catalog(fixture, services, source.id)
            native = AsyncMock()
            native.discover.return_value = document()
            discovery = CatalogDiscovery(readers, services.decryptor, native, publisher)
            with pytest.raises(DBAPIError):
                async with services.sessions.begin() as session:
                    await session.execute(text("SELECT ciphertext FROM credential_versions"))
            async with readers.begin() as session:
                assert (
                    list(await session.scalars(text("SELECT ciphertext FROM credential_versions")))
                    == []
                )
            receipt = await discovery.discover(fixture.identity(), source.id, selection())
            target, credentials, chosen = native.discover.await_args.args
            assert target.source_id == source.id
            assert target.credential_version_id == source.credential_version_id
            assert target.host == "db.example.com" and target.database_name == "synthetic"
            assert credentials.plaintext() == registration().credentials.plaintext()
            assert chosen == selection()
            assert receipt.revision == 1 and not hasattr(receipt, "payload")
            assert not hasattr(receipt, "credentials")
            assert await resolutions(fixture) == 1
            assert await counts(fixture, source.id) == (1, 1)

    asyncio.run(run())


@pytest.mark.parametrize("change", ["missing_grant", "other_tenant", "stale_user", "revoked"])
def test_current_authority_is_required_before_unwrap_or_native_dispatch(change) -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as publisher,
            reader_sessions(fixture) as readers,
        ):
            source = await services.service.register(fixture.identity(), registration())
            if change != "missing_grant":
                await grant_catalog(fixture, services, source.id)
            identity = fixture.identity(1 if change == "other_tenant" else 0)
            if change == "stale_user":
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        update(User).where(User.id == identity.user_id).values(auth_revision=2)
                    )
            if change == "revoked":
                await services.service.revoke(identity, source.id, expected_revision=1)
            decryptor, native = AsyncMock(), AsyncMock()
            with pytest.raises((AccessDenied, SourceUnavailable, SourceConflict)):
                await CatalogDiscovery(readers, decryptor, native, publisher).discover(
                    identity, source.id, selection()
                )
            decryptor.decrypt.assert_not_awaited()
            native.discover.assert_not_awaited()
            assert await resolutions(fixture) == 0
            assert await counts(fixture, source.id) == (0, 0)

    asyncio.run(run())


@pytest.mark.parametrize("failure", ["wrong_context", "noncanonical", "cancel", "audit"])
def test_secret_resolution_failure_or_audit_rollback_prevents_dispatch(failure) -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as publisher,
            reader_sessions(fixture) as readers,
        ):
            source = await services.service.register(fixture.identity(), registration())
            await grant_catalog(fixture, services, source.id)
            native, decryptor = AsyncMock(), AsyncMock()

            async def decode(envelope, context):
                if failure == "wrong_context":
                    context = replace(context, source_id=uuid4())
                if failure == "noncanonical":
                    return SecretBytes(b'{"password":"synthetic","username":"reader"}')
                return await services.decryptor.decrypt(envelope, context)

            decryptor.decrypt.side_effect = decode
            original = AuditRepository.record

            async def audit(self, action, *args, **kwargs):
                result = await original(self, action, *args, **kwargs)
                if action == SourceAction.CREDENTIAL_RESOLVED:
                    if failure == "cancel":
                        raise asyncio.CancelledError()
                    if failure == "audit":
                        raise RuntimeError("Synthetic audit failure")
                return result

            with patch.object(AuditRepository, "record", audit):
                with pytest.raises(
                    (CredentialProtectionError, asyncio.CancelledError, RuntimeError)
                ):
                    await CatalogDiscovery(readers, decryptor, native, publisher).discover(
                        fixture.identity(), source.id, selection()
                    )
            native.discover.assert_not_awaited()
            assert await resolutions(fixture) == 0
            assert await counts(fixture, source.id) == (0, 0)

    asyncio.run(run())


@pytest.mark.parametrize("when", ["after_secret", "during_native"])
@pytest.mark.parametrize("change", ["rotation", "grant", "user", "revocation"])
def test_changed_authority_cannot_dispatch_or_publish_old_metadata(when, change) -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as publisher,
            reader_sessions(fixture) as readers,
        ):
            identity = fixture.identity()
            source = await services.service.register(identity, registration())
            await grant_catalog(fixture, services, source.id)
            native = AsyncMock()
            discovery = CatalogDiscovery(readers, services.decryptor, native, publisher)

            async def mutate():
                if change == "rotation":
                    await services.service.rotate(
                        identity, source.id, registration().credentials, expected_revision=1
                    )
                elif change == "revocation":
                    await services.service.revoke(identity, source.id, expected_revision=1)
                elif change == "grant":
                    await SourceGrantService(services.sessions).change(
                        identity,
                        source.id,
                        fixture.memberships[0],
                        SourceScope.CATALOG_READ,
                        enabled=False,
                        expected_revision=1,
                        expected_membership_revision=1,
                        expected_source_revision=1,
                    )
                else:
                    async with async_sessionmaker(fixture.engine).begin() as session:
                        await session.execute(
                            update(User).where(User.id == identity.user_id).values(auth_revision=2)
                        )

            original = discovery._credentials

            async def credentials(*args):
                result = await original(*args)
                if when == "after_secret":
                    await mutate()
                return result

            async def discover(*args):
                if when == "during_native":
                    await mutate()
                return document()

            native.discover.side_effect = discover
            with patch.object(discovery, "_credentials", credentials):
                with pytest.raises((AccessDenied, SourceUnavailable, SourceConflict)):
                    await discovery.discover(identity, source.id, selection())
            assert native.discover.await_count == (when == "during_native")
            assert await resolutions(fixture) == 1
            assert await counts(fixture, source.id) == (0, 0)

    asyncio.run(run())


def test_head_race_rejects_stale_publication_and_timeout_is_safe() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as publisher,
            reader_sessions(fixture) as readers,
        ):
            identity = fixture.identity()
            source = await services.service.register(identity, registration())
            fence = await grant_catalog(fixture, services, source.id)
            native = AsyncMock()

            async def race(*args):
                await publisher.publish(
                    identity,
                    source.id,
                    document("integer"),
                    expected_fence=fence,
                    expected_revision=0,
                )
                return document()

            native.discover.side_effect = race
            discovery = CatalogDiscovery(readers, services.decryptor, native, publisher)
            with pytest.raises(SourceConflict):
                await discovery.discover(identity, source.id, selection())
            assert await counts(fixture, source.id) == (1, 1)
            native.discover.side_effect = TimeoutError("Synthetic private transport detail")
            with pytest.raises(SourceCatalogUnavailable) as error:
                await discovery.discover(identity, source.id, selection())
            assert "transport detail" not in str(error.value)
            assert await counts(fixture, source.id) == (1, 1)

    asyncio.run(run())


@pytest.mark.parametrize(
    "field,value",
    [
        ("id", uuid4()),
        ("organization_id", uuid4()),
        ("creator_membership_id", uuid4()),
        ("host", "other.example.com"),
        ("port", 6543),
        ("database_name", "other"),
        ("dialect", "mysql"),
        ("created_at", text("clock_timestamp()")),
        ("revision", 1),
        ("revision", 3),
    ],
)
def test_source_target_and_one_step_revision_are_database_enforced(field, value) -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            source = await services.service.register(fixture.identity(), registration())
            values = {"revision": 2, field: value}
            with pytest.raises(DBAPIError, match="immutable|advance once"):
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        update(DataSource).where(DataSource.id == source.id).values(**values)
                    )

    asyncio.run(run())


def test_revoked_source_cannot_be_reactivated_even_by_privileged_writer() -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            source = await services.service.register(fixture.identity(), registration())
            await services.service.revoke(fixture.identity(), source.id, expected_revision=1)
            with pytest.raises(DBAPIError, match="irreversible"):
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        update(DataSource)
                        .where(DataSource.id == source.id)
                        .values(revision=3, revoked_at=None)
                    )

    asyncio.run(run())


@pytest.mark.parametrize("phase", ["credential", "publication"])
def test_actual_deferred_commit_failure_never_returns_a_receipt(phase) -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as publisher,
            reader_sessions(fixture) as readers,
        ):
            identity = fixture.identity()
            source = await services.service.register(identity, registration())
            await grant_catalog(fixture, services, source.id)
            action = (
                SourceAction.CREDENTIAL_RESOLVED
                if phase == "credential"
                else SourceAction.CATALOG_PUBLISHED
            )
            name = f"qp_catalog_commit_{uuid4().hex}"
            owners = async_sessionmaker(fixture.engine)
            async with owners.begin() as session:
                await session.execute(
                    text(f"""
                    CREATE FUNCTION public.{name}() RETURNS trigger LANGUAGE plpgsql
                    SET search_path = pg_catalog AS $$
                    BEGIN
                        IF NEW.action = '{action.value}' THEN
                            RAISE EXCEPTION 'Synthetic catalog commit failure';
                        END IF;
                        RETURN NEW;
                    END; $$
                """)
                )
                await session.execute(
                    text(f"""
                    CREATE CONSTRAINT TRIGGER {name} AFTER INSERT ON audit_events
                    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
                    EXECUTE FUNCTION public.{name}()
                """)
                )
            try:
                native = AsyncMock()
                native.discover.return_value = document()
                with pytest.raises(DBAPIError, match="Synthetic catalog commit failure"):
                    await CatalogDiscovery(readers, services.decryptor, native, publisher).discover(
                        identity, source.id, selection()
                    )
                assert native.discover.await_count == (phase == "publication")
                assert await resolutions(fixture) == (phase == "publication")
                assert await counts(fixture, source.id) == (0, 0)
            finally:
                async with owners.begin() as session:
                    await session.execute(text(f"DROP TRIGGER {name} ON audit_events"))
                    await session.execute(text(f"DROP FUNCTION public.{name}()"))

    asyncio.run(run())


@pytest.mark.parametrize("failure", ["corrupt", "different_relation"])
def test_untrusted_native_output_cannot_publish_corrupt_or_unselected_metadata(failure) -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as publisher,
            reader_sessions(fixture) as readers,
        ):
            source = await services.service.register(fixture.identity(), registration())
            await grant_catalog(fixture, services, source.id)
            native = AsyncMock()
            value = document()
            if failure == "corrupt":
                value = replace(value, content_sha256="0" * 64)
            else:
                catalog = decode_catalog_document(value)
                value = encode_catalog_document(
                    replace(
                        catalog,
                        relations=(
                            replace(catalog.relations[0], name=RelationName("commerce", "other")),
                        ),
                    )
                )
            native.discover.return_value = value
            with pytest.raises((CatalogDocumentRejected, SourceCatalogRejected)):
                await CatalogDiscovery(readers, services.decryptor, native, publisher).discover(
                    fixture.identity(), source.id, selection()
                )
            assert await resolutions(fixture) == 1
            assert await counts(fixture, source.id) == (0, 0)

    asyncio.run(run())
