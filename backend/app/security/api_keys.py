import hashlib
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models import APIKey, Membership
from backend.app.models.system import utcnow
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import (
    AccessDenied,
    Permission,
    VerifiedIdentity,
    require_permission,
)
from backend.app.security.key_policy import (
    KEY_SCOPES,
    APIKeyConflict,
    InvalidAPIKey,
    KeyAction,
)
from backend.app.security.tenant_scope import (
    load_tenant_access,
    lock_tenant_organization,
    set_tenant_context,
)

_TOKEN = re.compile(r"qpk_([0-9a-f]{32})_([0-9a-f]{32})_([A-Za-z0-9_-]{43})", re.ASCII)


@dataclass(frozen=True)
class KeySnapshot:
    id: UUID
    creator_membership_id: UUID
    name: str
    prefix: str
    scopes: tuple[Permission, ...]
    revision: int
    created_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class IssuedKey:
    key: KeySnapshot
    secret: str = field(repr=False)


def _snapshot(key: APIKey) -> KeySnapshot:
    return KeySnapshot(
        key.id,
        key.creator_membership_id,
        key.name,
        f"qpk_{key.id.hex[:8]}",
        tuple(Permission(value) for value in key.scopes),
        key.revision,
        key.created_at,
        key.expires_at,
    )


def _replace_secret(key: APIKey) -> str:
    token = f"qpk_{key.id.hex}_{key.organization_id.hex}_{secrets.token_urlsafe(32)}"
    key.digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    return token


class APIKeyService:
    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def create(
        self,
        identity: VerifiedIdentity,
        name: str,
        scopes: frozenset[Permission],
        *,
        lifetime_days: int = 30,
    ) -> IssuedKey:
        if not 1 <= len(name.strip()) <= 80 or not 1 <= lifetime_days <= 90:
            raise ValueError("Invalid API key name or lifetime")
        if not scopes or not scopes <= KEY_SCOPES:
            raise AccessDenied("Permission denied.")
        async with self._sessions.begin() as session:
            await lock_tenant_organization(session, identity.organization_id)
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_API_KEYS)
            for scope in scopes:
                require_permission(access, scope)
            now = utcnow()
            count = await session.scalar(
                select(func.count())
                .select_from(APIKey)
                .where(
                    APIKey.organization_id == access.organization_id,
                    APIKey.revoked_at.is_(None),
                    APIKey.expires_at > now,
                )
            )
            if count is not None and count >= 100:
                raise APIKeyConflict()
            key = APIKey(
                id=uuid4(),
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                name=name.strip(),
                scopes=sorted(scope.value for scope in scopes),
                user_revision=identity.auth_revision,
                revision=1,
                created_at=now,
                expires_at=now + timedelta(days=lifetime_days),
            )
            token = _replace_secret(key)
            session.add(key)
            await AuditRepository(session, access).record(KeyAction.CREATED, "allowed", key.id)
            result = IssuedKey(_snapshot(key), token)
        return result

    async def list_current(self, identity: VerifiedIdentity) -> list[KeySnapshot]:
        async with self._sessions.begin() as session:
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_API_KEYS)
            rows = list(
                await session.scalars(
                    select(APIKey)
                    .where(
                        APIKey.organization_id == access.organization_id,
                        APIKey.revoked_at.is_(None),
                        APIKey.expires_at > utcnow(),
                    )
                    .order_by(APIKey.created_at.desc(), APIKey.id.desc())
                    .limit(101)
                )
            )
            if len(rows) > 100:
                raise APIKeyConflict()
            return [_snapshot(row) for row in rows]

    async def rotate(
        self, identity: VerifiedIdentity, key_id: UUID, expected_revision: int
    ) -> IssuedKey:
        async with self._sessions.begin() as session:
            await lock_tenant_organization(session, identity.organization_id)
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_API_KEYS)
            key = await session.scalar(
                select(APIKey).where(
                    APIKey.id == key_id,
                    APIKey.organization_id == access.organization_id,
                    APIKey.creator_membership_id == access.membership_id,
                    APIKey.revoked_at.is_(None),
                    APIKey.expires_at > utcnow(),
                )
            )
            if key is None:
                raise InvalidAPIKey()
            if key.revision != expected_revision:
                raise APIKeyConflict()
            for scope in key.scopes:
                require_permission(access, Permission(scope))
            key.revision += 1
            key.user_revision = identity.auth_revision
            token = _replace_secret(key)
            await AuditRepository(session, access).record(KeyAction.ROTATED, "allowed", key.id)
            result = IssuedKey(_snapshot(key), token)
        return result

    async def revoke(self, identity: VerifiedIdentity, key_id: UUID) -> None:
        async with self._sessions.begin() as session:
            await lock_tenant_organization(session, identity.organization_id)
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_API_KEYS)
            key = await session.scalar(
                select(APIKey).where(
                    APIKey.id == key_id,
                    APIKey.organization_id == access.organization_id,
                )
            )
            if key is None:
                raise InvalidAPIKey()
            if key.revoked_at is None:
                key.revoked_at = utcnow()
                await AuditRepository(session, access).record(KeyAction.REVOKED, "allowed", key.id)

    async def authenticate(self, token: str) -> VerifiedIdentity:
        match = _TOKEN.fullmatch(token)
        if match is None:
            raise InvalidAPIKey()
        key_id, organization_id = UUID(hex=match[1]), UUID(hex=match[2])
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        async with self._sessions.begin() as session:
            # The token's IDs only select a credential lookup, never authorize tenant access.
            await set_tenant_context(session, organization_id)
            key = await session.scalar(
                select(APIKey).where(
                    APIKey.id == key_id,
                    APIKey.organization_id == organization_id,
                    APIKey.digest == digest,
                    APIKey.revoked_at.is_(None),
                    APIKey.expires_at > utcnow(),
                )
            )
            if key is None:
                raise InvalidAPIKey()
            user_id = await session.scalar(
                select(Membership.user_id).where(
                    Membership.id == key.creator_membership_id,
                    Membership.organization_id == organization_id,
                )
            )
            if user_id is None:
                raise InvalidAPIKey()
            scopes = frozenset(Permission(scope) for scope in key.scopes)
            if not scopes or not scopes <= KEY_SCOPES:
                raise InvalidAPIKey()
            identity = VerifiedIdentity(
                user_id, organization_id, key.user_revision, scopes, key.id, key.revision
            )
            try:
                await load_tenant_access(session, identity)
            except AccessDenied:
                raise InvalidAPIKey() from None
        return identity
