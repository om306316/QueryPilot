from dataclasses import dataclass
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.connectors.catalog_document import CatalogDocument
from backend.app.models import (
    Membership,
    SchemaVersion,
    SourceCatalogHead,
    SourceColumnPolicy,
    SourceGrant,
    User,
)
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import (
    Permission,
    Role,
    TenantAccess,
    VerifiedIdentity,
    require_permission,
)
from backend.app.security.catalog_columns import (
    CatalogMetadata,
    RelationColumns,
    encode_column_policy,
    project_catalog,
)
from backend.app.security.source_policy import (
    SourceAction,
    SourceConflict,
    SourceScope,
    SourceUnavailable,
)
from backend.app.services.source_grants import SourceAccessFence, authorize_source_in_transaction


@dataclass(frozen=True)
class ColumnPolicyState:
    id: UUID
    source_id: UUID
    membership_id: UUID
    scope: SourceScope
    enabled: bool
    revision: int
    eligibility_revision: int
    catalog_version_id: UUID


def _state(policy: SourceColumnPolicy) -> ColumnPolicyState:
    return ColumnPolicyState(
        policy.id,
        policy.source_id,
        policy.membership_id,
        SourceScope(policy.scope),
        policy.enabled,
        policy.revision,
        policy.eligibility_revision,
        policy.catalog_version_id,
    )


async def _current_document(
    session: AsyncSession, fence: SourceAccessFence
) -> tuple[SchemaVersion, CatalogDocument]:
    version = await session.scalar(
        select(SchemaVersion)
        .join(
            SourceCatalogHead,
            (SourceCatalogHead.organization_id == SchemaVersion.organization_id)
            & (SourceCatalogHead.source_id == SchemaVersion.source_id)
            & (SourceCatalogHead.version_id == SchemaVersion.id),
        )
        .where(
            SourceCatalogHead.organization_id == fence.organization_id,
            SourceCatalogHead.source_id == fence.grant.source_id,
        )
    )
    if (
        version is None
        or version.source_revision != fence.grant.source_revision
        or version.credential_version_id != fence.credential_version_id
    ):
        raise SourceUnavailable()
    return version, CatalogDocument(version.payload, version.content_sha256)


async def load_visible_catalog(
    session: AsyncSession,
    access: TenantAccess,
    fence: SourceAccessFence,
    *,
    scope: SourceScope = SourceScope.CATALOG_READ,
) -> tuple[SchemaVersion, CatalogMetadata, ColumnPolicyState]:
    if fence.grant.scope != scope:
        raise SourceUnavailable()
    policy = await session.scalar(
        select(SourceColumnPolicy).where(
            SourceColumnPolicy.organization_id == access.organization_id,
            SourceColumnPolicy.source_id == fence.grant.source_id,
            SourceColumnPolicy.membership_id == access.membership_id,
            SourceColumnPolicy.scope == scope.value,
            SourceColumnPolicy.enabled.is_(True),
            SourceColumnPolicy.eligibility_revision == fence.grant.revision,
        )
    )
    if policy is None:
        raise SourceUnavailable()
    version, document = await _current_document(session, fence)
    if policy.catalog_version_id != version.id:
        raise SourceUnavailable()
    return version, project_catalog(document, policy.policy_payload), _state(policy)


class ColumnPolicyService:
    """Internal metadata authorization; deliberately has no SQL-admission conversion."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def grant(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        membership_id: UUID,
        scope: SourceScope,
        selection: tuple[RelationColumns, ...],
        *,
        expected_revision: int,
        expected_eligibility_revision: int,
        expected_catalog_version_id: UUID,
    ) -> ColumnPolicyState:
        if (
            type(expected_revision) is not int
            or expected_revision < 0
            or type(expected_eligibility_revision) is not int
            or expected_eligibility_revision < 1
        ):
            raise SourceConflict()
        async with self._sessions.begin() as session:
            access, fence = await authorize_source_in_transaction(
                session, identity, source_id, SourceScope.CATALOG_READ
            )
            require_permission(access, Permission.MANAGE_SOURCES)
            version, document = await _current_document(session, fence)
            if version.id != expected_catalog_version_id:
                raise SourceConflict()
            target_query = (
                select(SourceGrant)
                .join(
                    Membership,
                    (SourceGrant.organization_id == Membership.organization_id)
                    & (SourceGrant.membership_id == Membership.id),
                )
                .join(User, User.id == Membership.user_id)
                .where(
                    SourceGrant.organization_id == access.organization_id,
                    SourceGrant.source_id == source_id,
                    SourceGrant.membership_id == membership_id,
                    SourceGrant.scope == scope.value,
                    SourceGrant.enabled.is_(True),
                    SourceGrant.revision == expected_eligibility_revision,
                    SourceGrant.membership_revision == Membership.revision,
                    SourceGrant.source_revision == fence.grant.source_revision,
                    Membership.enabled.is_(True),
                    User.enabled.is_(True),
                )
            )
            if scope == SourceScope.QUERY_EXECUTE:
                target_query = target_query.where(Membership.role != Role.VIEWER)
            target = await session.scalar(target_query)
            if target is None:
                raise SourceUnavailable()
            payload = encode_column_policy(document, selection)
            policy = await session.scalar(
                select(SourceColumnPolicy).where(
                    SourceColumnPolicy.organization_id == access.organization_id,
                    SourceColumnPolicy.source_id == source_id,
                    SourceColumnPolicy.membership_id == membership_id,
                    SourceColumnPolicy.scope == scope.value,
                )
            )
            if policy is None:
                if expected_revision != 0:
                    raise SourceConflict()
                policy = SourceColumnPolicy(
                    id=uuid4(),
                    organization_id=access.organization_id,
                    source_id=source_id,
                    membership_id=membership_id,
                    scope=scope.value,
                    enabled=True,
                    revision=1,
                    eligibility_revision=target.revision,
                    catalog_version_id=version.id,
                    policy_payload=payload,
                )
                session.add(policy)
            else:
                if policy.revision != expected_revision:
                    raise SourceConflict()
                policy.enabled = True
                policy.revision += 1
                policy.eligibility_revision = target.revision
                policy.catalog_version_id = version.id
                policy.policy_payload = payload
            await AuditRepository(session, access).record(
                SourceAction.COLUMNS_CHANGED, "allowed", policy.id
            )
            return _state(policy)

    async def revoke(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        policy_id: UUID,
        *,
        expected_revision: int,
        expected_scope: SourceScope | None = None,
    ) -> ColumnPolicyState:
        if type(expected_revision) is not int or expected_revision < 1:
            raise SourceConflict()
        async with self._sessions.begin() as session:
            access, _ = await authorize_source_in_transaction(
                session, identity, source_id, SourceScope.CATALOG_READ
            )
            require_permission(access, Permission.MANAGE_SOURCES)
            policy = await session.scalar(
                select(SourceColumnPolicy).where(
                    SourceColumnPolicy.organization_id == access.organization_id,
                    SourceColumnPolicy.source_id == source_id,
                    SourceColumnPolicy.id == policy_id,
                )
            )
            if policy is None:
                raise SourceUnavailable()
            if expected_scope is not None and policy.scope != expected_scope.value:
                raise SourceUnavailable()
            if policy.revision != expected_revision:
                raise SourceConflict()
            policy.enabled = False
            policy.revision += 1
            await AuditRepository(session, access).record(
                SourceAction.COLUMNS_CHANGED, "allowed", policy.id
            )
            return _state(policy)

    async def read_metadata(self, identity: VerifiedIdentity, source_id: UUID) -> CatalogMetadata:
        async with self._sessions.begin() as session:
            access, fence = await authorize_source_in_transaction(
                session, identity, source_id, SourceScope.CATALOG_READ
            )
            version, metadata, _ = await load_visible_catalog(session, access, fence)
            await AuditRepository(session, access).record(
                SourceAction.CATALOG_READ, "allowed", version.id
            )
            return metadata
