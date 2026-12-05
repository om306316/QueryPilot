import asyncio
import json
import secrets
from contextlib import asynccontextmanager
from dataclasses import dataclass
from unittest.mock import AsyncMock

import pytest
from pydantic import SecretBytes
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.connectors.credentials import (
    CredentialContext,
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialEnvelope,
    CredentialProtectionError,
    DevelopmentKeyManager,
)
from backend.app.connectors.network import SourceNetworkDenied
from backend.app.models import AuditEvent, CredentialVersion, DataSource, Membership
from backend.app.repositories.audit import AuditRepository
from backend.app.security.api_keys import APIKeyService
from backend.app.security.authorization import AccessDenied, Permission
from backend.app.security.source_policy import SourceAction, SourceConflict, SourceUnavailable
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.source_credentials import (
    PostgresCredentials,
    PostgresSourceRegistration,
    SourceCredentialService,
)
from backend.tests.tenant_database import DATABASE_URL, Fixture, database, restrict

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


def registration() -> PostgresSourceRegistration:
    return PostgresSourceRegistration(
        name="Synthetic unverified source",
        host="DB.EXAMPLE.COM.",
        port=5432,
        database_name="synthetic",
        credentials=PostgresCredentials(
            username="synthetic_reader", password="synthetic_password_never_persisted"
        ),
    )


@dataclass
class Store:
    service: SourceCredentialService
    sessions: async_sessionmaker
    decryptor: CredentialDecryptor


@asynccontextmanager
async def store(fixture: Fixture):
    assert DATABASE_URL is not None
    owners = async_sessionmaker(fixture.engine)
    async with owners.begin() as session:
        await session.execute(
            text(f"GRANT SELECT, INSERT ON source_grants TO {fixture.quoted_role}")
        )
        await session.execute(
            text(
                "GRANT UPDATE (enabled, revision, membership_revision, source_revision) "
                "ON source_grants "
                f"TO {fixture.quoted_role}"
            )
        )
        await session.execute(
            text(f"GRANT SELECT, INSERT ON data_sources TO {fixture.quoted_role}")
        )
        await session.execute(
            text(
                "GRANT UPDATE (current_credential_id, revision, revoked_at) ON data_sources "
                f"TO {fixture.quoted_role}"
            )
        )
        await session.execute(text(f"GRANT INSERT ON credential_versions TO {fixture.quoted_role}"))
        await session.execute(
            text(
                "GRANT SELECT (id, organization_id, source_id) ON credential_versions "
                f"TO {fixture.quoted_role}"
            )
        )
    engine = create_async_engine(
        DATABASE_URL,
        hide_parameters=True,
        connect_args={"server_settings": {"role": fixture.role}},
    )
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    keys = DevelopmentKeyManager(
        {"synthetic": SecretBytes(secrets.token_bytes(32))}, "synthetic", environment="test"
    )
    try:
        yield Store(
            SourceCredentialService(
                sessions,
                CredentialEncryptor(keys),
                allowed_endpoints=frozenset({("db.example.com", 5432)}),
            ),
            sessions,
            CredentialDecryptor(keys),
        )
    finally:
        await engine.dispose()


def test_source_registration_rotation_and_revocation_are_atomic_and_secret_free() -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            service = services.service
            payload = registration()
            source = await service.register(fixture.identity(), payload)
            assert source.connection_state == "unverified"
            assert source.revision == 1
            assert "password" not in repr(source)
            assert payload.credentials.password.get_secret_value() not in repr(payload)
            assert (await service.list_sources(fixture.identity())) == [source]
            assert await service.list_sources(fixture.identity(1)) == []
            owners = async_sessionmaker(fixture.engine)
            async with owners.begin() as session:
                persisted = await session.get(DataSource, source.id)
                assert persisted is not None and persisted.host == "db.example.com"
                credential = await session.get(CredentialVersion, source.credential_version_id)
                assert credential is not None
                context = CredentialContext(fixture.organizations[0], source.id, credential.id)
                restored = await services.decryptor.decrypt(
                    CredentialEnvelope(
                        credential.key_id,
                        credential.wrapped_key,
                        credential.nonce,
                        credential.ciphertext,
                        credential.envelope_version,
                    ),
                    context,
                )
                assert json.loads(restored.get_secret_value()) == {
                    "username": "synthetic_reader",
                    "password": payload.credentials.password.get_secret_value(),
                }
                assert (
                    payload.credentials.password.get_secret_value().encode()
                    not in credential.ciphertext
                )
            # The wrapping writer can count/insert versions but cannot read encrypted values.
            with pytest.raises(DBAPIError):
                async with services.sessions.begin() as session:
                    await set_tenant_context(session, fixture.organizations[0])
                    await session.execute(select(CredentialVersion.ciphertext))
            for identity in (fixture.identity(1),):
                with pytest.raises(SourceUnavailable):
                    await service.rotate(
                        identity, source.id, payload.credentials, expected_revision=1
                    )
            rotated = await service.rotate(
                fixture.identity(),
                source.id,
                PostgresCredentials(username="synthetic_reader", password="synthetic replacement"),
                expected_revision=1,
            )
            assert (
                rotated.revision == 2
                and rotated.credential_version_id != source.credential_version_id
            )
            with pytest.raises(SourceConflict):
                await service.rotate(
                    fixture.identity(), source.id, payload.credentials, expected_revision=1
                )
            revoked = await service.revoke(fixture.identity(), source.id, expected_revision=2)
            assert revoked.revoked_at is not None and revoked.revision == 3
            assert (
                await service.revoke(fixture.identity(), source.id, expected_revision=3) == revoked
            )
            with pytest.raises(SourceUnavailable):
                await service.rotate(
                    fixture.identity(), source.id, payload.credentials, expected_revision=3
                )
            async with owners.begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(CredentialVersion)
                        .where(
                            CredentialVersion.source_id == source.id,
                        )
                    )
                    == 2
                )
                actions = list(
                    await session.scalars(
                        select(AuditEvent.action).where(
                            AuditEvent.resource_id == source.id,
                        )
                    )
                )
                assert sorted(actions) == sorted(
                    action.value
                    for action in (
                        SourceAction.REGISTERED,
                        SourceAction.CREDENTIAL_ROTATED,
                        SourceAction.REVOKED,
                    )
                )

    asyncio.run(run())


def test_source_scope_rls_composite_fk_and_immutable_versions() -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            source = await services.service.register(fixture.identity(), registration())
            other = await services.service.register(fixture.identity(1), registration())
            owners = async_sessionmaker(fixture.engine)
            async with owners.begin() as session:
                for table in ("data_sources", "credential_versions"):
                    flags = (
                        await session.execute(
                            text(
                                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                                "WHERE relname = :table"
                            ),
                            {"table": table},
                        )
                    ).one()
                    assert tuple(flags) == (True, True)
                await restrict(session, fixture)
                assert list(await session.scalars(select(DataSource.id))) == []
                await set_tenant_context(session, fixture.organizations[0])
                assert list(await session.scalars(select(DataSource.id))) == [source.id]
                assert list(await session.scalars(select(CredentialVersion.id))) == [
                    source.credential_version_id
                ]
            with pytest.raises(IntegrityError):
                async with owners.begin() as session:
                    await session.execute(
                        update(DataSource)
                        .where(DataSource.id == source.id)
                        .values(
                            current_credential_id=other.credential_version_id,
                            revision=DataSource.revision + 1,
                        )
                    )
            for statement in (
                update(CredentialVersion)
                .where(CredentialVersion.id == source.credential_version_id)
                .values(key_id="forbidden"),
                delete(CredentialVersion).where(
                    CredentialVersion.id == source.credential_version_id
                ),
                text(
                    "TRUNCATE credential_versions, source_probe_credential_resolutions, "
                    "source_probe_estimate_records, source_probe_driver_observations, "
                    "source_cost_authorizations, source_select_issued_effects, "
                    "source_select_credential_resolutions, source_result_records"
                ),
            ):
                with pytest.raises(DBAPIError):
                    async with owners.begin() as session:
                        await session.execute(statement)
            key = await APIKeyService(services.sessions).create(
                fixture.identity(),
                "Synthetic limited credential",
                frozenset({Permission.READ_ORGANIZATION}),
            )
            scoped_identity = await APIKeyService(services.sessions).authenticate(key.secret)
            with pytest.raises(AccessDenied):
                await services.service.register(scoped_identity, registration())
            async with owners.begin() as session:
                await session.execute(
                    update(Membership)
                    .where(Membership.id == fixture.memberships[0])
                    .values(role="VIEWER")
                )
            with pytest.raises(AccessDenied):
                await services.service.rotate(
                    fixture.identity(), source.id, registration().credentials, expected_revision=1
                )

    asyncio.run(run())


def test_source_failures_roll_back_versions_pointer_revision_and_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            service = services.service
            payload = registration()
            source = await service.register(fixture.identity(), payload)
            owners = async_sessionmaker(fixture.engine)
            with monkeypatch.context() as patch:
                patch.setattr(
                    AuditRepository, "record", AsyncMock(side_effect=RuntimeError("audit failure"))
                )
                for operation in (
                    service.register(fixture.identity(), payload),
                    service.rotate(
                        fixture.identity(), source.id, payload.credentials, expected_revision=1
                    ),
                    service.revoke(fixture.identity(), source.id, expected_revision=1),
                ):
                    with pytest.raises(RuntimeError, match="audit failure"):
                        await operation
            with monkeypatch.context() as patch:
                patch.setattr(
                    CredentialEncryptor,
                    "encrypt",
                    AsyncMock(side_effect=CredentialProtectionError()),
                )
                with pytest.raises(CredentialProtectionError):
                    await service.register(fixture.identity(), payload)
                with pytest.raises(CredentialProtectionError):
                    await service.rotate(
                        fixture.identity(), source.id, payload.credentials, expected_revision=1
                    )
            assert await service.list_sources(fixture.identity()) == [source]
            async with owners.begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(CredentialVersion)
                        .where(CredentialVersion.source_id == source.id)
                    )
                    == 1
                )
            with pytest.raises(SourceNetworkDenied):
                await service.register(
                    fixture.identity(),
                    payload.model_copy(update={"host": "not-allowed.example.com"}),
                )
            assert await service.list_sources(fixture.identity()) == [source]

    asyncio.run(run())


def test_source_rotation_is_serialized_and_version_quota_is_exact() -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            service, payload = services.service, registration()
            source = await service.register(fixture.identity(), payload)
            results = await asyncio.gather(
                *(
                    service.rotate(
                        fixture.identity(), source.id, payload.credentials, expected_revision=1
                    )
                    for _ in range(2)
                ),
                return_exceptions=True,
            )
            assert sum(isinstance(result, SourceConflict) for result in results) == 1
            assert sum(not isinstance(result, BaseException) for result in results) == 1
            for revision in range(2, 20):
                await service.rotate(
                    fixture.identity(), source.id, payload.credentials, expected_revision=revision
                )
            current = (await service.list_sources(fixture.identity()))[0]
            assert current.revision == 20
            with pytest.raises(SourceConflict):
                await service.rotate(
                    fixture.identity(), source.id, payload.credentials, expected_revision=20
                )
            for _ in range(49):
                await service.register(fixture.identity(), payload)
            assert len(await service.list_sources(fixture.identity())) == 50
            with pytest.raises(SourceConflict):
                await service.register(fixture.identity(), payload)

    asyncio.run(run())
