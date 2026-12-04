from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.tenancy import Membership, Organization
from backend.app.security.authorization import (
    AccessDenied,
    Permission,
    TenantAccess,
    require_permission,
)


class OrganizationRepository:
    def __init__(self, session: AsyncSession, access: TenantAccess) -> None:
        self.session = session
        self.access = access

    async def current(self) -> Organization:
        require_permission(self.access, Permission.READ_ORGANIZATION)
        result = await self.session.execute(
            select(Organization).where(Organization.id == self.access.organization_id)
        )
        organization = result.scalar_one_or_none()
        if organization is None:
            raise AccessDenied("Organization is unavailable.")
        return organization

    async def members(self, *, limit: int = 25) -> list[Membership]:
        require_permission(self.access, Permission.READ_MEMBERS)
        if not 1 <= limit <= 100:
            raise ValueError("Membership page limit must be between 1 and 100")
        result = await self.session.scalars(
            select(Membership)
            .where(Membership.organization_id == self.access.organization_id)
            .order_by(Membership.created_at, Membership.id)
            .limit(limit)
        )
        return list(result)
