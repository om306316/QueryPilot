from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models.api_keys import APIKey
from backend.app.models.authentication import AuthSession
from backend.app.models.system import utcnow
from backend.app.models.tenancy import Membership, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import (
    AccessDenied,
    Permission,
    Role,
    VerifiedIdentity,
    require_permission,
)
from backend.app.security.tenant_scope import load_tenant_access, lock_tenant_organization


class MembershipConflict(Exception):
    """The revision changed or the operation would remove the last active administrator."""


@dataclass(frozen=True)
class MembershipState:
    id: UUID
    user_id: UUID
    role: Role
    enabled: bool
    revision: int


class MembershipService:
    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def change(
        self,
        identity: VerifiedIdentity,
        membership_id: UUID,
        *,
        role: Role,
        enabled: bool,
        expected_revision: int,
    ) -> MembershipState:
        async with self._sessions.begin() as session:
            await lock_tenant_organization(session, identity.organization_id)
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.UPDATE_MEMBERS)
            member = await session.scalar(
                select(Membership).where(
                    Membership.id == membership_id,
                    Membership.organization_id == access.organization_id,
                )
            )
            if member is None:
                raise AccessDenied("Permission denied.")
            if member.revision != expected_revision:
                raise MembershipConflict()
            if member.role == Role.ADMIN and member.enabled and (role != Role.ADMIN or not enabled):
                others = await session.scalar(
                    select(func.count())
                    .select_from(Membership)
                    .join(User)
                    .where(
                        Membership.organization_id == access.organization_id,
                        Membership.id != member.id,
                        Membership.role == Role.ADMIN,
                        Membership.enabled.is_(True),
                        User.enabled.is_(True),
                    )
                )
                if not others:
                    raise MembershipConflict()
            member.role = role
            member.enabled = enabled
            member.revision += 1
            if not enabled:
                await session.execute(
                    update(AuthSession)
                    .where(
                        AuthSession.user_id == member.user_id,
                        AuthSession.organization_id == access.organization_id,
                        AuthSession.revoked_at.is_(None),
                    )
                    .values(revoked_at=utcnow())
                )
                await session.execute(
                    update(APIKey)
                    .where(
                        APIKey.creator_membership_id == member.id,
                        APIKey.organization_id == access.organization_id,
                        APIKey.revoked_at.is_(None),
                    )
                    .values(revoked_at=utcnow())
                )
            await AuditRepository(session, access).record(
                Permission.UPDATE_MEMBERS, "allowed", member.id
            )
            result = MembershipState(
                member.id, member.user_id, Role(member.role), member.enabled, member.revision
            )
        return result
