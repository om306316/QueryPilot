import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from uuid import UUID, uuid4

from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from backend.app.models import APIKey, AuditEvent, AuthSession, Membership, Organization, User
from backend.app.security.authorization import VerifiedIdentity

DATABASE_URL = os.environ.get("QUERYPILOT_TEST_DATABASE_URL")


@dataclass(frozen=True)
class Fixture:
    engine: AsyncEngine
    quoted_role: str
    role: str
    users: tuple[UUID, UUID]
    organizations: tuple[UUID, UUID]
    memberships: tuple[UUID, UUID]

    def identity(self, index: int = 0) -> VerifiedIdentity:
        return VerifiedIdentity(self.users[index], self.organizations[index])


@asynccontextmanager
async def database() -> AsyncIterator[Fixture]:
    assert DATABASE_URL is not None
    engine = create_async_engine(DATABASE_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    role = f"qp_test_{uuid4().hex}"
    quoted_role = engine.dialect.identifier_preparer.quote(role)
    users = (uuid4(), uuid4())
    organizations = (uuid4(), uuid4())
    memberships = (uuid4(), uuid4())
    created = False
    try:
        async with sessions.begin() as session:
            await session.execute(
                text(f"CREATE ROLE {quoted_role} NOLOGIN NOSUPERUSER NOBYPASSRLS")
            )
            await session.execute(text(f"GRANT USAGE ON SCHEMA public TO {quoted_role}"))
            await session.execute(
                text(f"GRANT SELECT, INSERT ON users, local_credentials TO {quoted_role}")
            )
            await session.execute(
                text(
                    "GRANT SELECT, INSERT ON organizations, memberships, audit_events "
                    f"TO {quoted_role}"
                )
            )
            await session.execute(
                text(
                    "GRANT SELECT, INSERT, UPDATE ON auth_sessions, session_tokens "
                    f"TO {quoted_role}"
                )
            )
            await session.execute(text(f"GRANT UPDATE (name) ON organizations TO {quoted_role}"))
            await session.execute(
                text(f"GRANT UPDATE (role, enabled, revision) ON memberships TO {quoted_role}")
            )
            await session.execute(text(f"GRANT UPDATE (auth_revision) ON users TO {quoted_role}"))
            await session.execute(text(f"GRANT SELECT, INSERT ON api_keys TO {quoted_role}"))
            await session.execute(
                text(
                    "GRANT UPDATE (digest, revision, user_revision, revoked_at) ON api_keys "
                    f"TO {quoted_role}"
                )
            )
            await session.execute(
                text(
                    "GRANT UPDATE (password_hash, changed_at) ON local_credentials "
                    f"TO {quoted_role}"
                )
            )
            session.add_all(User(id=user, email=f"{user.hex}@example.invalid") for user in users)
            session.add_all(
                Organization(id=organization, name=f"Synthetic organization {index}")
                for index, organization in enumerate(organizations)
            )
            await session.flush()
            session.add_all(
                Membership(
                    id=memberships[index],
                    organization_id=organizations[index],
                    user_id=users[index],
                    role="ADMIN",
                )
                for index in range(2)
            )
        created = True
        yield Fixture(engine, quoted_role, role, users, organizations, memberships)
    finally:
        if created:
            async with sessions.begin() as session:
                await session.execute(delete(AuthSession).where(AuthSession.user_id.in_(users)))
                await session.execute(
                    delete(APIKey).where(APIKey.organization_id.in_(organizations))
                )
                retained_audit = await session.scalar(
                    select(AuditEvent.id)
                    .where(AuditEvent.organization_id.in_(organizations))
                    .limit(1)
                )
                if retained_audit is None:
                    await session.execute(delete(Membership).where(Membership.id.in_(memberships)))
                    await session.execute(
                        delete(Organization).where(Organization.id.in_(organizations))
                    )
                    await session.execute(delete(User).where(User.id.in_(users)))
                # Committed audit actors survive until the disposable test database is removed.
                await session.execute(text(f"DROP OWNED BY {quoted_role}"))
                await session.execute(text(f"DROP ROLE {quoted_role}"))
        await engine.dispose()


async def restrict(session: AsyncSession, fixture: Fixture) -> None:
    await session.execute(text(f"SET LOCAL ROLE {fixture.quoted_role}"))
    assert (
        await session.scalar(
            text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")
        )
        is False
    )
