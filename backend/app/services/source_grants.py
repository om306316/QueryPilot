from dataclasses import dataclass
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models import DataSource, Membership, SourceGrant, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import (
    Permission,
    Role,
    TenantAccess,
    VerifiedIdentity,
    require_permission,
)
from backend.app.security.source_policy import (
    SourceAction,
    SourceConflict,
    SourceScope,
    SourceUnavailable,
)
from backend.app.security.tenant_scope import load_tenant_access, lock_tenant_organization


@dataclass(frozen=True)
class SourceGrantState:
    id: UUID
    source_id: UUID
    membership_id: UUID
    scope: SourceScope
    enabled: bool
    revision: int
    membership_revision: int
    source_revision: int


@dataclass(frozen=True)
class SourceAccessFence:
    """Eligibility observation only; never an executable or column-authorization artifact."""

    organization_id: UUID
    user_id: UUID
    user_revision: int
    grant: SourceGrantState
    credential_version_id: UUID


def _state(grant: SourceGrant) -> SourceGrantState:
    return SourceGrantState(
        grant.id,
        grant.source_id,
        grant.membership_id,
        SourceScope(grant.scope),
        grant.enabled,
        grant.revision,
        grant.membership_revision,
        grant.source_revision,
    )


async def _source(session: AsyncSession, organization_id: UUID, source_id: UUID) -> DataSource:
    source = await session.scalar(
        select(DataSource).where(
            DataSource.organization_id == organization_id,
            DataSource.id == source_id,
            DataSource.revoked_at.is_(None),
        )
    )
    if source is None:
        raise SourceUnavailable()
    return source


async def authorize_source_in_transaction(
    session: AsyncSession,
    identity: VerifiedIdentity,
    source_id: UUID,
    scope: SourceScope,
) -> tuple[TenantAccess, SourceAccessFence]:
    if not session.in_transaction():
        raise RuntimeError("Source authorization requires an explicit transaction")
    await lock_tenant_organization(session, identity.organization_id)
    access = await load_tenant_access(session, identity)
    if access.credential_permissions is not None or (
        scope == SourceScope.QUERY_EXECUTE and access.role == Role.VIEWER
    ):
        raise SourceUnavailable()
    source = await _source(session, access.organization_id, source_id)
    grant = await session.scalar(
        select(SourceGrant).where(
            SourceGrant.organization_id == access.organization_id,
            SourceGrant.source_id == source.id,
            SourceGrant.membership_id == access.membership_id,
            SourceGrant.scope == scope.value,
            SourceGrant.enabled.is_(True),
            SourceGrant.membership_revision == access.membership_revision,
            SourceGrant.source_revision == source.revision,
        )
    )
    if grant is None:
        raise SourceUnavailable()
    return access, SourceAccessFence(
        access.organization_id,
        access.user_id,
        identity.auth_revision,
        _state(grant),
        source.current_credential_id,
    )


class SourceGrantService:
    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def change(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        membership_id: UUID,
        scope: SourceScope,
        *,
        enabled: bool,
        expected_revision: int,
        expected_membership_revision: int,
        expected_source_revision: int,
    ) -> SourceGrantState:
        if expected_revision < 0:
            raise ValueError("Expected revision must be nonnegative")
        async with self._sessions.begin() as session:
            await lock_tenant_organization(session, identity.organization_id)
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_SOURCES)
            source = await _source(session, access.organization_id, source_id)
            if source.revision != expected_source_revision:
                raise SourceConflict()
            member_query = (
                select(Membership)
                .join(User)
                .where(
                    Membership.organization_id == access.organization_id,
                    Membership.id == membership_id,
                )
            )
            if enabled:
                member_query = member_query.where(
                    Membership.enabled.is_(True), User.enabled.is_(True)
                )
            member = await session.scalar(member_query)
            if member is None or (
                enabled and scope == SourceScope.QUERY_EXECUTE and member.role == Role.VIEWER
            ):
                raise SourceUnavailable()
            if member.revision != expected_membership_revision:
                raise SourceConflict()
            grant = await session.scalar(
                select(SourceGrant).where(
                    SourceGrant.organization_id == access.organization_id,
                    SourceGrant.source_id == source.id,
                    SourceGrant.membership_id == member.id,
                    SourceGrant.scope == scope.value,
                )
            )
            if grant is None:
                if expected_revision != 0:
                    raise SourceConflict()
                count = await session.scalar(
                    select(func.count())
                    .select_from(SourceGrant)
                    .where(
                        SourceGrant.organization_id == access.organization_id,
                        SourceGrant.source_id == source.id,
                    )
                )
                if count is not None and count >= 1000:
                    raise SourceConflict()
                grant = SourceGrant(
                    id=uuid4(),
                    organization_id=access.organization_id,
                    source_id=source.id,
                    membership_id=member.id,
                    scope=scope.value,
                    enabled=enabled,
                    revision=1,
                    membership_revision=member.revision,
                    source_revision=source.revision,
                )
                session.add(grant)
            else:
                if grant.revision != expected_revision:
                    raise SourceConflict()
                grant.enabled = enabled
                grant.revision += 1
                grant.membership_revision = member.revision
                grant.source_revision = source.revision
            await AuditRepository(session, access).record(
                SourceAction.GRANT_CHANGED, "allowed", grant.id
            )
            return _state(grant)

    async def list_grants(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
    ) -> list[SourceGrantState]:
        async with self._sessions.begin() as session:
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_SOURCES)
            await _source(session, access.organization_id, source_id)
            rows = list(
                await session.scalars(
                    select(SourceGrant)
                    .where(
                        SourceGrant.organization_id == access.organization_id,
                        SourceGrant.source_id == source_id,
                    )
                    .order_by(SourceGrant.id)
                    .limit(1001)
                )
            )
            if len(rows) > 1000:
                raise SourceConflict()
            return [_state(row) for row in rows]

    async def authorize(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        scope: SourceScope,
    ) -> SourceAccessFence:
        async with self._sessions.begin() as session:
            _, fence = await authorize_source_in_transaction(session, identity, source_id, scope)
            return fence
