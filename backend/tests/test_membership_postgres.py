import asyncio
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.models import AuditEvent, Membership
from backend.app.security.authorization import AccessDenied, Role, VerifiedIdentity
from backend.app.security.memberships import MembershipConflict, MembershipService
from backend.app.security.sessions import InvalidSession, SessionSecrets, SessionService
from backend.tests.tenant_database import DATABASE_URL, database

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


def test_membership_authorization_revision_and_tenant_scoped_revocation() -> None:
    async def run() -> None:
        assert DATABASE_URL is not None
        async with database() as fixture:
            engine = create_async_engine(
                DATABASE_URL,
                connect_args={"server_settings": {"role": fixture.role}},
            )
            sessions = async_sessionmaker(engine, expire_on_commit=False)
            service = MembershipService(sessions)
            tokens = SessionService(sessions)
            member_id = uuid4()
            try:
                with pytest.raises(MembershipConflict):
                    await service.change(
                        fixture.identity(),
                        fixture.memberships[0],
                        role=Role.VIEWER,
                        enabled=True,
                        expected_revision=1,
                    )
                with pytest.raises(AccessDenied):
                    await service.change(
                        fixture.identity(),
                        fixture.memberships[1],
                        role=Role.VIEWER,
                        enabled=True,
                        expected_revision=1,
                    )
                async with async_sessionmaker(fixture.engine).begin() as session:
                    session.add(
                        Membership(
                            id=member_id,
                            user_id=fixture.users[1],
                            organization_id=fixture.organizations[0],
                            role="VIEWER",
                        )
                    )
                other_identity = VerifiedIdentity(fixture.users[1], fixture.organizations[0])
                affected = await tokens.issue(other_identity)
                unaffected = await tokens.issue(fixture.identity(1))
                with pytest.raises(AccessDenied):
                    await service.change(
                        other_identity,
                        fixture.memberships[0],
                        role=Role.VIEWER,
                        enabled=True,
                        expected_revision=1,
                    )
                changed = await service.change(
                    fixture.identity(),
                    member_id,
                    role=Role.ANALYST,
                    enabled=True,
                    expected_revision=1,
                )
                assert changed.role == Role.ANALYST and changed.revision == 2
                with pytest.raises(MembershipConflict):
                    await service.change(
                        fixture.identity(),
                        member_id,
                        role=Role.ADMIN,
                        enabled=True,
                        expected_revision=1,
                    )
                await service.change(
                    fixture.identity(),
                    member_id,
                    role=Role.ANALYST,
                    enabled=False,
                    expected_revision=2,
                )
                with pytest.raises(InvalidSession):
                    await tokens.authenticate(affected.access_token)
                assert await tokens.authenticate(unaffected.access_token) == fixture.identity(1)
                await service.change(
                    fixture.identity(),
                    member_id,
                    role=Role.ANALYST,
                    enabled=True,
                    expected_revision=3,
                )
                with pytest.raises(InvalidSession):
                    await tokens.authenticate(affected.access_token)
                async with async_sessionmaker(fixture.engine)() as session:
                    actions = list(
                        await session.scalars(
                            select(AuditEvent).where(AuditEvent.resource_id == member_id)
                        )
                    )
                    assert len(actions) == 3
                    assert {event.action for event in actions} == {"members.update"}
                    assert {event.actor_membership_id for event in actions} == {
                        fixture.memberships[0]
                    }
            finally:
                await engine.dispose()

    asyncio.run(run())


def test_concurrent_admin_self_demotion_preserves_one_enabled_admin() -> None:
    async def run() -> None:
        assert DATABASE_URL is not None
        async with database() as fixture:
            member_id = uuid4()
            async with async_sessionmaker(fixture.engine).begin() as session:
                session.add(
                    Membership(
                        id=member_id,
                        user_id=fixture.users[1],
                        organization_id=fixture.organizations[0],
                        role="ADMIN",
                    )
                )
            engine = create_async_engine(
                DATABASE_URL,
                connect_args={"server_settings": {"role": fixture.role}},
            )
            try:
                service = MembershipService(async_sessionmaker(engine, expire_on_commit=False))
                outcomes = await asyncio.gather(
                    service.change(
                        fixture.identity(),
                        fixture.memberships[0],
                        role=Role.VIEWER,
                        enabled=True,
                        expected_revision=1,
                    ),
                    service.change(
                        VerifiedIdentity(fixture.users[1], fixture.organizations[0]),
                        member_id,
                        role=Role.VIEWER,
                        enabled=True,
                        expected_revision=1,
                    ),
                    return_exceptions=True,
                )
                assert sum(isinstance(result, MembershipConflict) for result in outcomes) == 1
                assert sum(not isinstance(result, BaseException) for result in outcomes) == 1
                async with async_sessionmaker(fixture.engine)() as session:
                    remaining = list(
                        await session.scalars(
                            select(Membership).where(
                                Membership.organization_id == fixture.organizations[0],
                                Membership.role == "ADMIN",
                                Membership.enabled.is_(True),
                            )
                        )
                    )
                    assert len(remaining) == 1
            finally:
                await engine.dispose()

    asyncio.run(run())


def test_audit_failure_rolls_back_membership_and_session_revocation() -> None:
    async def run() -> None:
        assert DATABASE_URL is not None
        async with database() as fixture:
            member_id = uuid4()
            async with async_sessionmaker(fixture.engine).begin() as session:
                session.add(
                    Membership(
                        id=member_id,
                        user_id=fixture.users[1],
                        organization_id=fixture.organizations[0],
                        role="VIEWER",
                    )
                )
            engine = create_async_engine(
                DATABASE_URL,
                connect_args={"server_settings": {"role": fixture.role}},
            )
            try:
                sessions = async_sessionmaker(engine, expire_on_commit=False)
                tokens = SessionService(sessions)
                identity = VerifiedIdentity(fixture.users[1], fixture.organizations[0])
                issued = await tokens.issue(identity)
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        text(f"REVOKE INSERT ON audit_events FROM {fixture.quoted_role}")
                    )
                with pytest.raises(DBAPIError):
                    await MembershipService(sessions).change(
                        fixture.identity(),
                        member_id,
                        role=Role.VIEWER,
                        enabled=False,
                        expected_revision=1,
                    )
                assert await tokens.authenticate(issued.access_token) == identity
                async with async_sessionmaker(fixture.engine)() as session:
                    member = await session.get(Membership, member_id)
                    assert member is not None and member.enabled and member.revision == 1
            finally:
                await engine.dispose()

    asyncio.run(run())


def test_concurrent_session_issue_cannot_survive_disable_and_reenable() -> None:
    async def run() -> None:
        assert DATABASE_URL is not None
        async with database() as fixture:
            member_id = uuid4()
            async with async_sessionmaker(fixture.engine).begin() as session:
                session.add(
                    Membership(
                        id=member_id,
                        user_id=fixture.users[1],
                        organization_id=fixture.organizations[0],
                        role="VIEWER",
                    )
                )
            engine = create_async_engine(
                DATABASE_URL, connect_args={"server_settings": {"role": fixture.role}}
            )
            try:
                sessions = async_sessionmaker(engine, expire_on_commit=False)
                service = MembershipService(sessions)
                tokens = SessionService(sessions)
                identity = VerifiedIdentity(fixture.users[1], fixture.organizations[0])
                for revision in (1, 3, 5):
                    outcomes = await asyncio.wait_for(
                        asyncio.gather(
                            tokens.issue(identity),
                            service.change(
                                fixture.identity(),
                                member_id,
                                role=Role.VIEWER,
                                enabled=False,
                                expected_revision=revision,
                            ),
                            return_exceptions=True,
                        ),
                        timeout=15,
                    )
                    issued = outcomes[0]
                    assert isinstance(issued, SessionSecrets | AccessDenied)
                    assert not isinstance(outcomes[1], BaseException)
                    await service.change(
                        fixture.identity(),
                        member_id,
                        role=Role.VIEWER,
                        enabled=True,
                        expected_revision=revision + 1,
                    )
                    if isinstance(issued, SessionSecrets):
                        with pytest.raises(InvalidSession):
                            await tokens.authenticate(issued.access_token)
            finally:
                await engine.dispose()

    asyncio.run(run())
