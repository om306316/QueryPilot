import asyncio
from uuid import uuid4

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
)

from backend.app.models import AuditEvent, Membership, Organization
from backend.app.repositories.audit import AuditRepository
from backend.app.repositories.organizations import OrganizationRepository
from backend.app.security.authorization import AccessDenied, Permission, Role, VerifiedIdentity
from backend.app.security.tenant_scope import load_tenant_access
from backend.tests.tenant_database import DATABASE_URL, database, restrict

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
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
