import hashlib
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from uuid import UUID

from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from backend.app.models.authentication import AuthSession, SessionToken
from backend.app.models.system import utcnow
from backend.app.models.tenancy import User
from backend.app.security.auth_audit import AuthAction, record_auth_event
from backend.app.security.authorization import AccessDenied, VerifiedIdentity
from backend.app.security.tenant_scope import load_tenant_access, lock_tenant_organization

_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
_ACCESS_LIFETIME = timedelta(minutes=15)
_SESSION_LIFETIME = timedelta(days=30)


class InvalidSession(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Session is unavailable.")


class RefreshStatus(StrEnum):
    ROTATED = "rotated"
    INVALID = "invalid"
    REUSED = "reused"


@dataclass(frozen=True)
class SessionSecrets:
    session_id: UUID
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    access_expires_at: datetime
    refresh_expires_at: datetime


@dataclass(frozen=True)
class RefreshResult:
    status: RefreshStatus
    secrets: SessionSecrets | None = field(default=None, repr=False)


def _digest(token: str) -> str | None:
    if _TOKEN_PATTERN.fullmatch(token) is None:
        return None
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _new_tokens(session: AsyncSession, family: AuthSession, now: datetime) -> SessionSecrets:
    access = secrets.token_urlsafe(32)
    refresh = secrets.token_urlsafe(32)
    access_expiry = min(now + _ACCESS_LIFETIME, family.expires_at)
    session.add(
        SessionToken(
            session_id=family.id,
            access_digest=hashlib.sha256(access.encode("ascii")).hexdigest(),
            refresh_digest=hashlib.sha256(refresh.encode("ascii")).hexdigest(),
            access_expires_at=access_expiry,
        )
    )
    return SessionSecrets(family.id, access, refresh, access_expiry, family.expires_at)


class SessionService:
    """Owns transactions so reuse revocation persists even when refresh is rejected."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions
        bind = sessions.kw.get("bind")
        if not isinstance(bind, AsyncEngine) or bind.dialect.name != "postgresql":
            raise RuntimeError("Session lifecycle requires PostgreSQL row locking")

    async def issue(
        self, identity: VerifiedIdentity, *, action: AuthAction = AuthAction.SESSION_CREATED
    ) -> SessionSecrets:
        # The caller must be a trusted authentication adapter, never a request tenant selector.
        async with self._sessions.begin() as session:
            result = await self.issue_in_transaction(session, identity, action=action)
        return result

    async def issue_in_transaction(
        self,
        session: AsyncSession,
        identity: VerifiedIdentity,
        *,
        action: AuthAction = AuthAction.SESSION_CREATED,
    ) -> SessionSecrets:
        if identity.credential_permissions is not None or identity.credential_id is not None:
            raise InvalidSession()
        await lock_tenant_organization(session, identity.organization_id)
        await load_tenant_access(session, identity)
        now = utcnow()
        family = AuthSession(
            user_id=identity.user_id,
            organization_id=identity.organization_id,
            user_revision=identity.auth_revision,
            expires_at=now + _SESSION_LIFETIME,
        )
        session.add(family)
        await session.flush()
        tokens = _new_tokens(session, family, now)
        await record_auth_event(session, identity, action, "allowed", family.id)
        return tokens

    async def authenticate(self, access_token: str) -> VerifiedIdentity:
        digest = _digest(access_token)
        if digest is None:
            raise InvalidSession()
        identity: VerifiedIdentity | None = None
        async with self._sessions.begin() as session:
            now = utcnow()
            family = await session.scalar(
                select(AuthSession)
                .join(SessionToken)
                .where(
                    SessionToken.access_digest == digest,
                    SessionToken.consumed_at.is_(None),
                    SessionToken.access_expires_at > now,
                    AuthSession.expires_at > now,
                    AuthSession.revoked_at.is_(None),
                )
            )
            if family is not None:
                candidate = VerifiedIdentity(
                    family.user_id, family.organization_id, family.user_revision
                )
                try:
                    await load_tenant_access(session, candidate)
                except AccessDenied:
                    family.revoked_at = utcnow()
                    await record_auth_event(
                        session, candidate, AuthAction.SESSION_DENIED, "denied", family.id
                    )
                else:
                    identity = candidate
        if identity is None:
            raise InvalidSession()
        return identity

    async def refresh(self, refresh_token: str) -> RefreshResult:
        digest = _digest(refresh_token)
        if digest is None:
            return RefreshResult(RefreshStatus.INVALID)
        async with self._sessions.begin() as session:
            family_id = await session.scalar(
                select(SessionToken.session_id).where(SessionToken.refresh_digest == digest)
            )
            if family_id is None:
                return RefreshResult(RefreshStatus.INVALID)
            # Lock the family before reading token consumption: concurrent replays serialize.
            family = await session.scalar(
                select(AuthSession).where(AuthSession.id == family_id).with_for_update()
            )
            now = utcnow()
            if family is None or family.revoked_at is not None or family.expires_at <= now:
                return RefreshResult(RefreshStatus.INVALID)
            token = await session.scalar(
                select(SessionToken).where(SessionToken.refresh_digest == digest)
            )
            if token is None:
                return RefreshResult(RefreshStatus.INVALID)
            if token.consumed_at is not None:
                family.revoked_at = now
                await record_auth_event(
                    session,
                    VerifiedIdentity(family.user_id, family.organization_id, family.user_revision),
                    AuthAction.REFRESH_REPLAY,
                    "denied",
                    family.id,
                )
                result = RefreshResult(RefreshStatus.REUSED)
            else:
                try:
                    await load_tenant_access(
                        session,
                        VerifiedIdentity(
                            family.user_id, family.organization_id, family.user_revision
                        ),
                    )
                except AccessDenied:
                    family.revoked_at = now
                    await record_auth_event(
                        session,
                        VerifiedIdentity(
                            family.user_id, family.organization_id, family.user_revision
                        ),
                        AuthAction.SESSION_DENIED,
                        "denied",
                        family.id,
                    )
                    result = RefreshResult(RefreshStatus.INVALID)
                else:
                    token.consumed_at = now
                    result = RefreshResult(RefreshStatus.ROTATED, _new_tokens(session, family, now))
                    await record_auth_event(
                        session,
                        VerifiedIdentity(
                            family.user_id, family.organization_id, family.user_revision
                        ),
                        AuthAction.REFRESH,
                        "allowed",
                        family.id,
                    )
        return result

    async def logout(self, refresh_token: str) -> None:
        digest = _digest(refresh_token)
        if digest is None:
            return
        async with self._sessions.begin() as session:
            family = await session.scalar(
                select(AuthSession)
                .where(
                    AuthSession.id.in_(
                        select(SessionToken.session_id).where(SessionToken.refresh_digest == digest)
                    ),
                    AuthSession.revoked_at.is_(None),
                )
                .with_for_update()
            )
            if family is not None:
                family.revoked_at = utcnow()
                await record_auth_event(
                    session,
                    VerifiedIdentity(family.user_id, family.organization_id, family.user_revision),
                    AuthAction.LOGOUT,
                    "allowed",
                    family.id,
                )

    async def revoke_user(self, identity: VerifiedIdentity) -> None:
        async with self._sessions.begin() as session:
            await self.revoke_user_in_transaction(session, identity)

    async def revoke_user_in_transaction(
        self, session: AsyncSession, identity: VerifiedIdentity
    ) -> None:
        if not session.in_transaction():
            raise RuntimeError("Account-wide revocation requires an explicit transaction")
        if identity.credential_permissions is not None or identity.credential_id is not None:
            raise InvalidSession()
        await session.execute(text("SET LOCAL statement_timeout = '15s'"))
        user = await session.scalar(
            select(User).where(User.id == identity.user_id).with_for_update()
        )
        if user is None:
            raise InvalidSession()
        await load_tenant_access(session, identity)
        user.auth_revision += 1
        await session.execute(
            update(AuthSession)
            .where(
                AuthSession.user_id == identity.user_id,
                AuthSession.revoked_at.is_(None),
            )
            .values(revoked_at=utcnow())
        )
        await record_auth_event(
            session, identity, AuthAction.USER_SESSIONS_REVOKED, "allowed", identity.user_id
        )
