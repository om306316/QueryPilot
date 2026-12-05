import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol
from uuid import UUID

from pydantic import SecretBytes
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.connectors.catalog_document import (
    CatalogDocument,
    decode_catalog_document,
    encode_catalog_document,
)
from backend.app.connectors.credentials import (
    CredentialContext,
    CredentialDecryptor,
    CredentialEnvelope,
    CredentialProtectionError,
)
from backend.app.connectors.postgres_catalog import (
    RelationName,
    SourceCatalogRejected,
    SourceCatalogUnavailable,
    discover_postgres_catalog,
    validate_catalog_selection,
)
from backend.app.connectors.postgres_transport import postgres_source_transport
from backend.app.models import CredentialVersion, DataSource
from backend.app.models.schema_catalog import MAX_CATALOG_VERSIONS
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import Permission, VerifiedIdentity, require_permission
from backend.app.security.source_policy import SourceAction, SourceConflict, SourceScope
from backend.app.services.schema_catalog import PublishedCatalog, SchemaCatalogService
from backend.app.services.source_credentials import PostgresCredentials
from backend.app.services.source_grants import (
    SourceAccessFence,
    authorize_source_in_transaction,
)


@dataclass(frozen=True)
class SourceTarget:
    source_id: UUID
    credential_version_id: UUID
    host: str = field(repr=False)
    port: int
    database_name: str = field(repr=False)


def _target(source: DataSource) -> SourceTarget:
    return SourceTarget(
        source.id, source.current_credential_id, source.host, source.port, source.database_name
    )


def decode_source_credentials(plaintext: SecretBytes) -> PostgresCredentials:
    try:
        credentials = PostgresCredentials.model_validate_json(
            plaintext.get_secret_value(), strict=True
        )
        if credentials.plaintext().get_secret_value() != plaintext.get_secret_value():
            raise CredentialProtectionError()
        return credentials
    except ValueError:
        raise CredentialProtectionError() from None


class MetadataReader(Protocol):
    async def discover(
        self,
        target: SourceTarget,
        credentials: PostgresCredentials,
        selection: tuple[RelationName, ...],
    ) -> CatalogDocument: ...


class NativeMetadataReader:
    """Only the fixed, bounded metadata operation; no arbitrary SQL or row sampling."""

    def __init__(self, *, allowed_endpoints: frozenset[tuple[str, int]], trusted_ca: Path) -> None:
        self._allowed_endpoints, self._trusted_ca = allowed_endpoints, trusted_ca

    async def discover(
        self,
        target: SourceTarget,
        credentials: PostgresCredentials,
        selection: tuple[RelationName, ...],
    ) -> CatalogDocument:
        validate_catalog_selection(selection)
        async with postgres_source_transport(
            target.host,
            target.port,
            allowed_endpoints=self._allowed_endpoints,
            database=target.database_name,
            username=credentials.username,
            password=credentials.password,
            trusted_ca=self._trusted_ca,
        ) as connection:
            return encode_catalog_document(await discover_postgres_catalog(connection, selection))


class CatalogDiscovery:
    """Internal metadata composition; never returns credentials or approves source SQL."""

    def __init__(
        self,
        readers: async_sessionmaker[AsyncSession],
        decryptor: CredentialDecryptor,
        native: MetadataReader,
        publisher: SchemaCatalogService,
    ) -> None:
        self._readers, self._decryptor = readers, decryptor
        self._native, self._publisher = native, publisher

    async def _credentials(
        self, identity: VerifiedIdentity, source_id: UUID
    ) -> tuple[SourceAccessFence, SourceTarget, PostgresCredentials]:
        async with self._readers.begin() as session:
            access, fence = await authorize_source_in_transaction(
                session, identity, source_id, SourceScope.CATALOG_READ
            )
            require_permission(access, Permission.MANAGE_SOURCES)
            source = await session.scalar(
                select(DataSource).where(
                    DataSource.id == source_id, DataSource.organization_id == access.organization_id
                )
            )
            version = await session.scalar(
                select(CredentialVersion).where(
                    CredentialVersion.id == fence.credential_version_id,
                    CredentialVersion.source_id == source_id,
                    CredentialVersion.organization_id == access.organization_id,
                )
            )
            if source is None or version is None:
                raise SourceConflict()
            envelope = CredentialEnvelope(
                version.key_id,
                version.wrapped_key,
                version.nonce,
                version.ciphertext,
                version.envelope_version,
            )
            try:
                async with asyncio.timeout(5):
                    plaintext = await self._decryptor.decrypt(
                        envelope, CredentialContext(access.organization_id, source_id, version.id)
                    )
            except TimeoutError:
                raise CredentialProtectionError() from None
            credentials = decode_source_credentials(plaintext)
            await AuditRepository(session, access).record(
                SourceAction.CREDENTIAL_RESOLVED, "allowed", version.id
            )
            return fence, _target(source), credentials

    async def _current(
        self, identity: VerifiedIdentity, target: SourceTarget, expected: SourceAccessFence
    ) -> None:
        async with self._readers.begin() as session:
            access, current = await authorize_source_in_transaction(
                session, identity, target.source_id, SourceScope.CATALOG_READ
            )
            require_permission(access, Permission.MANAGE_SOURCES)
            source = await session.scalar(
                select(DataSource).where(
                    DataSource.id == target.source_id,
                    DataSource.organization_id == access.organization_id,
                )
            )
            if current != expected or source is None or _target(source) != target:
                raise SourceConflict()

    async def discover(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        selection: tuple[RelationName, ...],
    ) -> PublishedCatalog:
        validate_catalog_selection(selection)
        try:
            async with asyncio.timeout(30):
                revision = await self._publisher.head_revision(identity, source_id)
                if revision >= MAX_CATALOG_VERSIONS:
                    raise SourceConflict()
                fence, target, credentials = await self._credentials(identity, source_id)
                await self._current(identity, target, fence)
                document = await self._native.discover(target, credentials, selection)
                catalog = decode_catalog_document(document)
                if {relation.name for relation in catalog.relations} != set(selection):
                    raise SourceCatalogRejected("selection")
                return await self._publisher.publish(
                    identity,
                    source_id,
                    document,
                    expected_fence=fence,
                    expected_revision=revision,
                )
        except TimeoutError:
            raise SourceCatalogUnavailable() from None
