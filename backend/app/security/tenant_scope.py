from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.api_keys import APIKey
from backend.app.models.system import utcnow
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
    statement = (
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
    if identity.credential_id is not None:
        if identity.credential_permissions is None or identity.credential_revision is None:
            raise AccessDenied("Credential is unavailable.")
        statement = statement.join(
            APIKey,
            (APIKey.creator_membership_id == Membership.id)
            & (APIKey.organization_id == Membership.organization_id),
        ).where(
            APIKey.id == identity.credential_id,
            APIKey.revision == identity.credential_revision,
            APIKey.user_revision == identity.auth_revision,
            APIKey.revoked_at.is_(None),
            APIKey.expires_at > utcnow(),
        )
    result = await session.execute(statement)
    membership = result.scalar_one_or_none()
    if membership is None:
        raise AccessDenied("Membership is unavailable.")
    return TenantAccess(
        user_id=membership.user_id,
        organization_id=membership.organization_id,
        membership_id=membership.id,
        role=Role(membership.role),
        membership_revision=membership.revision,
        credential_permissions=identity.credential_permissions,
        credential_id=identity.credential_id,
        credential_revision=identity.credential_revision,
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
