import asyncio
import secrets
from uuid import UUID, uuid4

from email_validator import EmailNotValidError, validate_email
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models import LocalCredential, Membership, Organization, User
from backend.app.models.system import utcnow
from backend.app.security.auth_audit import AuthAction, record_auth_event
from backend.app.security.authorization import AccessDenied, Role, VerifiedIdentity
from backend.app.security.passwords import InvalidPassword, hash_password, verify_password
from backend.app.security.sessions import SessionSecrets, SessionService
from backend.app.security.tenant_scope import set_tenant_context


class InvalidCredentials(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Credentials are unavailable.")


class RegistrationConflict(Exception):
    pass


class InvalidOrganizationName(ValueError):
    pass


def normalize_email(email: str) -> str:
    return validate_email(email, check_deliverability=False).normalized.casefold()


class LocalAuthService:
    """Local identity adapter; HTTP abuse/CSRF controls must wrap this service."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions
        self.sessions = SessionService(sessions)
        self._password_capacity = asyncio.Semaphore(2)
        self._dummy_hash = hash_password(secrets.token_urlsafe(32))

    async def register(self, email: str, password: str, organization_name: str) -> SessionSecrets:
        canonical = normalize_email(email)
        name = organization_name.strip()
        if not 1 <= len(name) <= 120:
            raise InvalidOrganizationName("Organization names must contain 1 to 120 characters.")
        async with self._password_capacity:
            encoded = await asyncio.to_thread(hash_password, password)
        user_id, organization_id = uuid4(), uuid4()
        try:
            async with self._sessions.begin() as session:
                session.add(User(id=user_id, email=canonical))
                await session.flush()
                # Set scope before inserting tenant-owned rows, including under non-owner RLS.
                await set_tenant_context(session, organization_id)
                session.add(Organization(id=organization_id, name=name))
                session.add(LocalCredential(user_id=user_id, password_hash=encoded))
                await session.flush()
                session.add(
                    Membership(
                        organization_id=organization_id, user_id=user_id, role=Role.ADMIN.value
                    )
                )
                await session.flush()
                result = await self.sessions.issue_in_transaction(
                    session, VerifiedIdentity(user_id, organization_id), action=AuthAction.REGISTER
                )
        except IntegrityError as error:
            if getattr(error.orig, "sqlstate", None) != "23505":
                raise
            raise RegistrationConflict("Account could not be created.") from None
        return result

    async def login(self, email: str, password: str, organization_id: UUID) -> SessionSecrets:
        try:
            canonical = normalize_email(email)
        except EmailNotValidError:
            canonical = ""
        async with self._sessions() as session:
            row = (
                await session.execute(
                    select(User.id, User.auth_revision, User.enabled, LocalCredential.password_hash)
                    .join(LocalCredential, LocalCredential.user_id == User.id)
                    .where(User.email == canonical)
                )
            ).one_or_none()
        encoded = self._dummy_hash if row is None else row.password_hash
        try:
            async with self._password_capacity:
                valid = await asyncio.to_thread(verify_password, encoded, password)
        except InvalidPassword:
            valid = False
        if row is None or not valid or not row.enabled:
            raise InvalidCredentials()
        try:
            return await self.sessions.issue(
                VerifiedIdentity(row.id, organization_id, row.auth_revision),
                action=AuthAction.LOGIN,
            )
        except AccessDenied:
            raise InvalidCredentials() from None

    async def change_password(
        self, identity: VerifiedIdentity, current_password: str, new_password: str
    ) -> None:
        async with self._sessions() as session:
            encoded = await session.scalar(
                select(LocalCredential.password_hash).where(
                    LocalCredential.user_id == identity.user_id
                )
            )
        async with self._password_capacity:
            try:
                valid = await asyncio.to_thread(
                    verify_password,
                    self._dummy_hash if encoded is None else encoded,
                    current_password,
                )
            except InvalidPassword:
                raise InvalidCredentials() from None
            if encoded is None or not valid:
                raise InvalidCredentials()
            replacement = await asyncio.to_thread(hash_password, new_password)
        async with self._sessions.begin() as session:
            await self.sessions.revoke_user_in_transaction(session, identity)
            changed = await session.scalar(
                update(LocalCredential)
                .where(
                    LocalCredential.user_id == identity.user_id,
                    LocalCredential.password_hash == encoded,
                )
                .values(password_hash=replacement, changed_at=utcnow())
                .returning(LocalCredential.user_id)
            )
            if changed is None:
                raise InvalidCredentials()
            await record_auth_event(
                session, identity, AuthAction.PASSWORD_CHANGED, "allowed", identity.user_id
            )
