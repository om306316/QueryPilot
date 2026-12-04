from enum import StrEnum
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models import AuditEvent, Membership
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.tenant_scope import set_tenant_context


class AuthAction(StrEnum):
    REGISTER = "auth.register"
    LOGIN = "auth.login"
    SESSION_CREATED = "auth.session.created"
    REFRESH = "auth.refresh"
    REFRESH_REPLAY = "auth.refresh.replay"
    LOGOUT = "auth.logout"
    SESSION_DENIED = "auth.session.denied"
    USER_SESSIONS_REVOKED = "auth.sessions.revoked"
    PASSWORD_CHANGED = "auth.password.changed"


async def record_auth_event(
    session: AsyncSession,
    identity: VerifiedIdentity,
    action: AuthAction,
    outcome: Literal["allowed", "denied"],
    resource_id: UUID,
) -> None:
    await set_tenant_context(session, identity.organization_id)
    # A disabled historical actor can still be audited, never authorized by this lookup.
    actor = await session.scalar(
        select(Membership.id).where(
            Membership.organization_id == identity.organization_id,
            Membership.user_id == identity.user_id,
        )
    )
    if actor is None:
        raise RuntimeError("The session's audit actor is unavailable")
    session.add(
        AuditEvent(
            organization_id=identity.organization_id,
            actor_membership_id=actor,
            action=action.value,
            outcome=outcome,
            resource_id=resource_id,
        )
    )
    await session.flush()
