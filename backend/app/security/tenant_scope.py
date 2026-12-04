from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.tenancy import Membership, Organization, User
from backend.app.security.authorization import AccessDenied, Role, TenantAccess, VerifiedIdentity


async def set_tenant_context(session: AsyncSession, organization_id: UUID) -> None:
    if not session.in_transaction():
        raise RuntimeError("Tenant access requires an explicit transaction")
    if session.get_bind().dialect.name != "postgresql":
        raise RuntimeError("Tenant isolation requires PostgreSQL; no SQLite fallback is permitted")
    await session.execute(
        text("SELECT set_config('querypilot.organization_id', :organization_id, true)"),
        {"organization_id": str(organization_id)},
    )


async def load_tenant_access(session: AsyncSession, identity: VerifiedIdentity) -> TenantAccess:
    await set_tenant_context(session, identity.organization_id)
    result = await session.execute(
        select(Membership)
        .join(User, User.id == Membership.user_id)
        .where(
            Membership.organization_id == identity.organization_id,
            Membership.user_id == identity.user_id,
            Membership.enabled.is_(True),
            User.enabled.is_(True),
            User.auth_revision == identity.auth_revision,
        )
    )
    membership = result.scalar_one_or_none()
    if membership is None:
        raise AccessDenied("Membership is unavailable.")
    return TenantAccess(
        user_id=membership.user_id,
        organization_id=membership.organization_id,
        membership_id=membership.id,
        role=Role(membership.role),
        membership_revision=membership.revision,
    )


async def lock_tenant_organization(session: AsyncSession, organization_id: UUID) -> None:
    await set_tenant_context(session, organization_id)
    # Serialize membership writers and session issuance without blocking FK key-share locks.
    organization = await session.scalar(
        select(Organization)
        .where(Organization.id == organization_id)
        .with_for_update(key_share=True)
    )
    if organization is None:
        raise AccessDenied("Organization is unavailable.")
