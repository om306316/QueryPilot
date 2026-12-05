import asyncio
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.connectors.credentials import CredentialEnvelope
from backend.app.connectors.postgres_row_scope import SourceRowScope
from backend.app.models import SourceRowMapping, SourceRowMappingRevocation
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import (
    Permission,
    TenantAccess,
    VerifiedIdentity,
    require_permission,
)
from backend.app.security.catalog_columns import CatalogMetadata
from backend.app.security.source_policy import SourceConflict, SourceScope
from backend.app.security.source_row_mapping import (
    SourceMappingAction,
    SourceMappingContext,
    SourceMappingDecryptor,
    SourceMappingEncryptor,
    SourceMappingPayload,
    SourceMappingProtectionError,
    SourceMappingUnavailable,
)
from backend.app.security.tenant_scope import load_tenant_access, lock_tenant_organization
from backend.app.services.analysis_jobs import database_clock
from backend.app.services.column_policy import load_visible_catalog
from backend.app.services.source_grants import authorize_source_in_transaction


@dataclass(frozen=True)
class SourceMappingReceipt:
    id: UUID
    source_id: UUID
    catalog_version_id: UUID
    credential_version_id: UUID
    created_at: datetime
    status: str = "operator_attested_requires_native_policy_verification"


def _context(row: SourceRowMapping) -> SourceMappingContext:
    return SourceMappingContext(
        row.organization_id,
        row.creator_membership_id,
        row.id,
        row.source_id,
        row.catalog_version_id,
        row.credential_version_id,
        row.created_at,
    )


async def _visible_selection(
    session: AsyncSession,
    identity: VerifiedIdentity,
    source_id: UUID,
    selection: SourceRowScope,
    *,
    catalog_id: UUID,
    credential_id: UUID,
) -> TenantAccess:
    access, fence = await authorize_source_in_transaction(
        session, identity, source_id, SourceScope.CATALOG_READ
    )
    catalog, metadata, _ = await load_visible_catalog(session, access, fence)
    if catalog.id != catalog_id or fence.credential_version_id != credential_id:
        raise SourceConflict()
    _require_column(
        metadata, selection.relation.schema, selection.relation.table, selection.tenant_column
    )
    return access


def _require_column(
    metadata: CatalogMetadata, schema_name: str, table_name: str, tenant_column: str
) -> None:
    relation = next(
        (
            item
            for item in metadata.relations
            if item.name.schema == schema_name and item.name.table == table_name
        ),
        None,
    )
    if relation is None or not any(
        column.name == tenant_column and column.type_name == "uuid" and not column.nullable
        for column in relation.columns
    ):
        raise SourceMappingUnavailable()


class SourceMappingWriter:
    """Explicit administrator attestation, not native policy verification or query authority."""

    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], encryptor: SourceMappingEncryptor
    ) -> None:
        self._sessions, self._encryptor = sessions, encryptor

    async def attest(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        selection: SourceRowScope,
        *,
        expected_catalog_version_id: UUID,
        expected_credential_version_id: UUID,
    ) -> SourceMappingReceipt:
        payload = SourceMappingPayload(
            source_id=source_id,
            catalog_version_id=expected_catalog_version_id,
            credential_version_id=expected_credential_version_id,
            selection=selection,
        )
        async with self._sessions.begin() as session:
            await lock_tenant_organization(session, identity.organization_id)
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_SOURCES)
            await _visible_selection(
                session,
                identity,
                source_id,
                selection,
                catalog_id=expected_catalog_version_id,
                credential_id=expected_credential_version_id,
            )
            if (
                await session.scalar(
                    select(SourceRowMapping.id).where(
                        SourceRowMapping.organization_id == access.organization_id,
                        SourceRowMapping.source_id == source_id,
                        SourceRowMapping.catalog_version_id == expected_catalog_version_id,
                        SourceRowMapping.schema_name == selection.relation.schema,
                        SourceRowMapping.table_name == selection.relation.table,
                    )
                )
                is not None
            ):
                raise SourceConflict()
            row = SourceRowMapping(
                id=uuid4(),
                organization_id=access.organization_id,
                source_id=source_id,
                catalog_version_id=expected_catalog_version_id,
                credential_version_id=expected_credential_version_id,
                creator_membership_id=access.membership_id,
                user_revision=identity.auth_revision,
                membership_revision=access.membership_revision,
                schema_name=selection.relation.schema,
                table_name=selection.relation.table,
                tenant_column=selection.tenant_column,
                created_at=await database_clock(session),
            )
            try:
                async with asyncio.timeout(5):
                    envelope = await self._encryptor.encrypt(payload, _context(row))
            except TimeoutError:
                raise SourceMappingProtectionError() from None
            row.key_id, row.envelope_version = envelope.key_id, envelope.version
            row.wrapped_key, row.nonce, row.ciphertext = (
                envelope.wrapped_key,
                envelope.nonce,
                envelope.ciphertext,
            )
            session.add(row)
            await session.flush()
            await AuditRepository(session, access).record(
                SourceMappingAction.ATTESTED, "allowed", row.id
            )
            return SourceMappingReceipt(
                row.id, source_id, row.catalog_version_id, row.credential_version_id, row.created_at
            )

    async def revoke(self, identity: VerifiedIdentity, mapping_id: UUID) -> None:
        async with self._sessions.begin() as session:
            await lock_tenant_organization(session, identity.organization_id)
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_SOURCES)
            source_id = await session.scalar(
                select(SourceRowMapping.source_id).where(
                    SourceRowMapping.id == mapping_id,
                    SourceRowMapping.organization_id == access.organization_id,
                )
            )
            if source_id is None:
                raise SourceMappingUnavailable()
            if (
                await session.scalar(
                    select(SourceRowMappingRevocation.id).where(
                        SourceRowMappingRevocation.id == mapping_id,
                        SourceRowMappingRevocation.organization_id == access.organization_id,
                    )
                )
                is not None
            ):
                raise SourceConflict()
            session.add(
                SourceRowMappingRevocation(
                    id=mapping_id,
                    organization_id=access.organization_id,
                    source_id=source_id,
                    creator_membership_id=access.membership_id,
                    user_revision=identity.auth_revision,
                    membership_revision=access.membership_revision,
                    created_at=await database_clock(session),
                )
            )
            await session.flush()
            await AuditRepository(session, access).record(
                SourceMappingAction.REVOKED, "allowed", mapping_id
            )


class SourceMappingReader:
    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], decryptor: SourceMappingDecryptor
    ) -> None:
        self._sessions, self._decryptor = sessions, decryptor

    async def resolve(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        mapping_id: UUID,
        *,
        expected_catalog_version_id: UUID,
        expected_credential_version_id: UUID,
    ) -> SourceRowScope:
        async with self._sessions.begin() as session:
            access, fence = await authorize_source_in_transaction(
                session, identity, source_id, SourceScope.QUERY_EXECUTE
            )
            catalog, metadata, _ = await load_visible_catalog(
                session, access, fence, scope=SourceScope.QUERY_EXECUTE
            )
            if catalog.id != expected_catalog_version_id or (
                fence.credential_version_id != expected_credential_version_id
            ):
                raise SourceConflict()
            row = await session.scalar(
                select(SourceRowMapping).where(
                    SourceRowMapping.organization_id == access.organization_id,
                    SourceRowMapping.source_id == source_id,
                    SourceRowMapping.id == mapping_id,
                    SourceRowMapping.catalog_version_id == catalog.id,
                    SourceRowMapping.credential_version_id == fence.credential_version_id,
                    ~select(SourceRowMappingRevocation.id)
                    .where(
                        SourceRowMappingRevocation.id == SourceRowMapping.id,
                        SourceRowMappingRevocation.organization_id == access.organization_id,
                    )
                    .exists(),
                )
            )
            if row is None:
                raise SourceMappingUnavailable()
            _require_column(metadata, row.schema_name, row.table_name, row.tenant_column)
            try:
                async with asyncio.timeout(5):
                    payload = await self._decryptor.decrypt(
                        CredentialEnvelope(
                            row.key_id,
                            row.wrapped_key,
                            row.nonce,
                            row.ciphertext,
                            row.envelope_version,
                        ),
                        _context(row),
                    )
            except TimeoutError:
                raise SourceMappingProtectionError() from None
            if (
                payload.selection.relation.schema != row.schema_name
                or payload.selection.relation.table != row.table_name
                or payload.selection.tenant_column != row.tenant_column
            ):
                raise SourceMappingProtectionError()
            await AuditRepository(session, access).record(
                SourceMappingAction.READ, "allowed", row.id
            )
            return payload.selection
