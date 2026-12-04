import asyncio
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from backend.app.models import AuditEvent, Membership, Organization, User
from backend.app.repositories.audit import AuditRepository
from backend.app.repositories.organizations import OrganizationRepository
from backend.app.security.authorization import AccessDenied, Permission, Role, VerifiedIdentity
from backend.app.security.tenant_scope import load_tenant_access

DATABASE_URL = os.environ.get("QUERYPILOT_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


@dataclass(frozen=True)
class Fixture:
    engine: AsyncEngine
    quoted_role: str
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
                text(
                    "GRANT SELECT, INSERT ON organizations, memberships, audit_events "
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
        yield Fixture(engine, quoted_role, users, organizations, memberships)
    finally:
        if created:
            async with sessions.begin() as session:
                # All audit-writing test transactions roll back; no audit history is deleted.
                await session.execute(delete(Membership).where(Membership.id.in_(memberships)))
                await session.execute(
                    delete(Organization).where(Organization.id.in_(organizations))
                )
                await session.execute(delete(User).where(User.id.in_(users)))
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


def test_missing_context_cross_tenant_reads_and_writes_fail_closed() -> None:
    async def run() -> None:
        async with database() as fixture:
            async with AsyncSession(fixture.engine) as session:
                transaction = await session.begin()
                try:
                    await restrict(session, fixture)
                    assert list(await session.scalars(select(Organization))) == []
                    access = await load_tenant_access(session, fixture.identity())
                    assert access.role == Role.ADMIN
                    assert (
                        await OrganizationRepository(session, access).current()
                    ).id == fixture.organizations[0]
                    assert {row.id for row in await session.scalars(select(Organization))} == {
                        fixture.organizations[0]
                    }
                    assert {row.id for row in await session.scalars(select(Membership))} == {
                        fixture.memberships[0]
                    }
                    with pytest.raises(DBAPIError):
                        async with session.begin_nested():
                            session.add(
                                Organization(id=uuid4(), name="Forbidden different organization")
                            )
                            await session.flush()
                finally:
                    await transaction.rollback()

    asyncio.run(run())


def test_composite_ownership_and_append_only_audit() -> None:
    async def run() -> None:
        async with database() as fixture:
            async with AsyncSession(fixture.engine) as session:
                transaction = await session.begin()
                try:
                    await restrict(session, fixture)
                    access = await load_tenant_access(session, fixture.identity())
                    event_id = await AuditRepository(session, access).record(
                        Permission.READ_ORGANIZATION, "allowed", fixture.organizations[0]
                    )
                    assert [row.id for row in await AuditRepository(session, access).recent()] == [
                        event_id
                    ]
                    with pytest.raises(IntegrityError):
                        async with session.begin_nested():
                            session.add(
                                AuditEvent(
                                    organization_id=fixture.organizations[0],
                                    actor_membership_id=fixture.memberships[1],
                                    action=Permission.READ_ORGANIZATION.value,
                                    outcome="allowed",
                                )
                            )
                            await session.flush()
                    # The immutable trigger also denies mutation by the test database owner.
                    await session.execute(text("RESET ROLE"))
                    for statement in (
                        "UPDATE audit_events SET outcome = 'denied'",
                        "DELETE FROM audit_events",
                        "TRUNCATE audit_events",
                    ):
                        with pytest.raises(DBAPIError):
                            async with session.begin_nested():
                                await session.execute(text(statement))
                finally:
                    await transaction.rollback()

    asyncio.run(run())


def test_membership_revocation_and_role_are_loaded_from_database() -> None:
    async def run() -> None:
        async with database() as fixture:
            async with AsyncSession(fixture.engine) as session:
                transaction = await session.begin()
                try:
                    await session.execute(
                        update(Membership)
                        .where(Membership.id == fixture.memberships[0])
                        .values(role="ANALYST", revision=2)
                    )
                    await restrict(session, fixture)
                    access = await load_tenant_access(session, fixture.identity())
                    assert access.role == Role.ANALYST and access.membership_revision == 2
                    with pytest.raises(AccessDenied):
                        await OrganizationRepository(session, access).members()
                    with pytest.raises(AccessDenied):
                        await AuditRepository(session, access).recent()
                    with pytest.raises(AccessDenied):
                        await load_tenant_access(
                            session, VerifiedIdentity(fixture.users[1], fixture.organizations[0])
                        )
                    await session.execute(text("RESET ROLE"))
                    await session.execute(
                        update(Membership)
                        .where(Membership.id == fixture.memberships[0])
                        .values(enabled=False)
                    )
                    await restrict(session, fixture)
                    with pytest.raises(AccessDenied):
                        await load_tenant_access(session, fixture.identity())
                finally:
                    await transaction.rollback()

    asyncio.run(run())


def test_pool_reuse_does_not_inherit_previous_tenant() -> None:
    async def run() -> None:
        async with database() as fixture:
            sessions = async_sessionmaker(fixture.engine)
            async with sessions.begin() as session:
                await restrict(session, fixture)
                await load_tenant_access(session, fixture.identity())
                assert await session.scalar(select(Organization.id)) == fixture.organizations[0]
            async with sessions.begin() as session:
                # pool_size=1 forces reuse after the first transaction committed.
                await restrict(session, fixture)
                assert list(await session.scalars(select(Organization))) == []
                await load_tenant_access(session, fixture.identity(1))
                assert await session.scalar(select(Organization.id)) == fixture.organizations[1]

    asyncio.run(run())
