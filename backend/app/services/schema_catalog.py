from dataclasses import dataclass
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.connectors.catalog_document import CatalogDocument, decode_catalog_document
from backend.app.models import SchemaVersion, SourceCatalogHead
from backend.app.models.schema_catalog import MAX_CATALOG_VERSIONS
from backend.app.models.system import utcnow
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import Permission, VerifiedIdentity, require_permission
from backend.app.security.source_policy import SourceAction, SourceConflict, SourceScope
from backend.app.services.source_grants import (
    SourceAccessFence,
    authorize_source_in_transaction,
)


@dataclass(frozen=True)
class PublishedCatalog:
    """Publication receipt only; contains no metadata payload or execution authority."""

    id: UUID
    source_id: UUID
    revision: int
    source_revision: int
    credential_version_id: UUID
    content_sha256: str


async def _head_revision(
    session: AsyncSession, organization_id: UUID, source_id: UUID
) -> tuple[SourceCatalogHead | None, int]:
    head = await session.get(SourceCatalogHead, (organization_id, source_id))
    if head is None:
        return None, 0
    revision = await session.scalar(
        select(SchemaVersion.revision).where(
            SchemaVersion.organization_id == organization_id,
            SchemaVersion.source_id == source_id,
            SchemaVersion.id == head.version_id,
        )
    )
    if revision is None:
        raise SourceConflict()
    return head, revision


class SchemaCatalogService:
    """Internal storage boundary; does not discover, connect, disclose or authorize SQL."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def head_revision(self, identity: VerifiedIdentity, source_id: UUID) -> int:
        async with self._sessions.begin() as session:
            access, _ = await authorize_source_in_transaction(
                session, identity, source_id, SourceScope.CATALOG_READ
            )
            require_permission(access, Permission.MANAGE_SOURCES)
            _, revision = await _head_revision(session, access.organization_id, source_id)
            return revision

    async def publish(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        document: CatalogDocument,
        *,
        expected_fence: SourceAccessFence,
        expected_revision: int,
    ) -> PublishedCatalog:
        if type(expected_revision) is not int or not 0 <= expected_revision < MAX_CATALOG_VERSIONS:
            raise SourceConflict()
        decode_catalog_document(document)
        async with self._sessions.begin() as session:
            access, fence = await authorize_source_in_transaction(
                session, identity, source_id, SourceScope.CATALOG_READ
            )
            require_permission(access, Permission.MANAGE_SOURCES)
            if fence != expected_fence:
                raise SourceConflict()
            head, revision = await _head_revision(session, access.organization_id, source_id)
            if revision != expected_revision:
                raise SourceConflict()
            version = SchemaVersion(
                id=uuid4(),
                organization_id=access.organization_id,
                source_id=source_id,
                credential_version_id=fence.credential_version_id,
                creator_membership_id=access.membership_id,
                revision=revision + 1,
                source_revision=fence.grant.source_revision,
                payload=document.payload,
                content_sha256=document.content_sha256,
                created_at=utcnow(),
            )
            session.add(version)
            await session.flush()
            if head is None:
                session.add(
                    SourceCatalogHead(
                        organization_id=access.organization_id,
                        source_id=source_id,
                        version_id=version.id,
                    )
                )
            else:
                head.version_id = version.id
            await AuditRepository(session, access).record(
                SourceAction.CATALOG_PUBLISHED, "allowed", version.id
            )
            return PublishedCatalog(
                version.id,
                source_id,
                version.revision,
                version.source_revision,
                version.credential_version_id,
                version.content_sha256,
            )
