import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.models import AuditEvent, AuthSession, Membership, SessionToken, User
from backend.app.models.system import utcnow
from backend.app.security.authorization import AccessDenied, VerifiedIdentity
from backend.app.security.sessions import (
    InvalidSession,
    RefreshStatus,
    SessionSecrets,
    SessionService,
)
from backend.tests.tenant_database import DATABASE_URL, Fixture, database

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


@asynccontextmanager
async def service(fixture: Fixture) -> AsyncIterator[SessionService]:
    assert DATABASE_URL is not None
    engine = create_async_engine(
        DATABASE_URL,
        hide_parameters=True,
        pool_size=2,
        max_overflow=0,
        connect_args={"server_settings": {"role": fixture.role}},
    )
    try:
        yield SessionService(async_sessionmaker(engine, expire_on_commit=False))
    finally:
        await engine.dispose()


def test_rotation_storage_and_replay_revocation_persist() -> None:
    async def run() -> None:
        async with database() as fixture, service(fixture) as sessions:
            first = await sessions.issue(fixture.identity())
            other = await sessions.issue(fixture.identity(1))
            assert await sessions.authenticate(first.access_token) == fixture.identity()
            assert first.access_token not in repr(first)
            assert first.refresh_token not in repr(first)
            async with async_sessionmaker(fixture.engine)() as session:
                stored = (await session.scalars(select(SessionToken))).all()
                assert len(stored) == 2
                assert all(
                    len(row.access_digest) == len(row.refresh_digest) == 64 for row in stored
                )
                assert all(first.access_token != row.access_digest for row in stored)
                assert all(first.refresh_token != row.refresh_digest for row in stored)
            rotated = await sessions.refresh(first.refresh_token)
            assert rotated.status == RefreshStatus.ROTATED and rotated.secrets is not None
            assert rotated.secrets.refresh_expires_at == first.refresh_expires_at
            assert rotated.secrets.refresh_token != first.refresh_token
            with pytest.raises(InvalidSession):
                await sessions.authenticate(first.access_token)
            assert await sessions.authenticate(rotated.secrets.access_token) == fixture.identity()
            assert (await sessions.refresh(first.refresh_token)).status == RefreshStatus.REUSED
            with pytest.raises(InvalidSession):
                await sessions.authenticate(rotated.secrets.access_token)
            assert (
                await sessions.refresh(rotated.secrets.refresh_token)
            ).status == RefreshStatus.INVALID
            assert await sessions.authenticate(other.access_token) == fixture.identity(1)
            async with async_sessionmaker(fixture.engine)() as session:
                replay = await session.scalar(
                    select(AuditEvent).where(
                        AuditEvent.organization_id == fixture.organizations[0],
                        AuditEvent.action == "auth.refresh.replay",
                    )
                )
                assert replay is not None and replay.outcome == "denied"
                assert replay.actor_membership_id == fixture.memberships[0]
                assert replay.resource_id == first.session_id

    asyncio.run(run())


def test_concurrent_refresh_has_one_winner_and_revokes_family() -> None:
    async def run() -> None:
        async with database() as fixture, service(fixture) as sessions:
            first = await sessions.issue(fixture.identity())
            results = await asyncio.gather(
                sessions.refresh(first.refresh_token), sessions.refresh(first.refresh_token)
            )
            assert {result.status for result in results} == {
                RefreshStatus.ROTATED,
                RefreshStatus.REUSED,
            }
            winner = next(result.secrets for result in results if result.secrets is not None)
            assert winner is not None
            with pytest.raises(InvalidSession):
                await sessions.authenticate(winner.access_token)

    asyncio.run(run())


def test_missing_audit_permission_rolls_back_session_issue() -> None:
    async def run() -> None:
        async with database() as fixture, service(fixture) as sessions:
            admin = async_sessionmaker(fixture.engine)
            async with admin.begin() as session:
                await session.execute(
                    text(f"REVOKE INSERT ON audit_events FROM {fixture.quoted_role}")
                )
            with pytest.raises(DBAPIError):
                await sessions.issue(fixture.identity())
            async with admin() as session:
                assert (
                    await session.scalar(
                        select(AuthSession.id).where(AuthSession.user_id == fixture.users[0])
                    )
                    is None
                )

    asyncio.run(run())


def test_expiry_logout_user_revocation_and_disabled_membership() -> None:
    async def run() -> None:
        async with database() as fixture, service(fixture) as sessions:
            first = await sessions.issue(fixture.identity())
            second = await sessions.issue(fixture.identity())
            other = await sessions.issue(fixture.identity(1))
            await sessions.logout(first.refresh_token)
            await sessions.logout(first.refresh_token)
            with pytest.raises(InvalidSession):
                await sessions.authenticate(first.access_token)
            assert (await sessions.refresh(first.refresh_token)).status == RefreshStatus.INVALID
            await sessions.revoke_user(fixture.identity())
            identity = VerifiedIdentity(fixture.users[0], fixture.organizations[0], 2)
            with pytest.raises(InvalidSession):
                await sessions.authenticate(second.access_token)
            assert await sessions.authenticate(other.access_token) == fixture.identity(1)
            disabled = await sessions.issue(identity)
            admin = async_sessionmaker(fixture.engine)
            async with admin.begin() as session:
                await session.execute(
                    update(Membership)
                    .where(Membership.id == fixture.memberships[0])
                    .values(enabled=False)
                )
            with pytest.raises(InvalidSession):
                await sessions.authenticate(disabled.access_token)
            with pytest.raises(AccessDenied):
                await sessions.issue(identity)
            async with admin.begin() as session:
                await session.execute(
                    update(Membership)
                    .where(Membership.id == fixture.memberships[0])
                    .values(enabled=True)
                )
            assert (await sessions.refresh(disabled.refresh_token)).status == RefreshStatus.INVALID
            expired = await sessions.issue(identity)
            async with admin.begin() as session:
                await session.execute(
                    update(SessionToken)
                    .where(SessionToken.session_id == expired.session_id)
                    .values(access_expires_at=utcnow() - timedelta(seconds=1))
                )
            with pytest.raises(InvalidSession):
                await sessions.authenticate(expired.access_token)
            rotated = await sessions.refresh(expired.refresh_token)
            assert rotated.status == RefreshStatus.ROTATED and rotated.secrets is not None
            async with admin.begin() as session:
                await session.execute(
                    update(AuthSession)
                    .where(AuthSession.id == expired.session_id)
                    .values(expires_at=utcnow() - timedelta(seconds=1))
                )
            assert (
                await sessions.refresh(rotated.secrets.refresh_token)
            ).status == RefreshStatus.INVALID
            with pytest.raises(InvalidSession):
                await sessions.authenticate(rotated.secrets.access_token)
            refresh_only = await sessions.issue(identity)
            async with admin.begin() as session:
                await session.execute(
                    update(Membership)
                    .where(Membership.id == fixture.memberships[0])
                    .values(enabled=False)
                )
            assert (
                await sessions.refresh(refresh_only.refresh_token)
            ).status == RefreshStatus.INVALID
            async with admin.begin() as session:
                await session.execute(
                    update(Membership)
                    .where(Membership.id == fixture.memberships[0])
                    .values(enabled=True)
                )
            with pytest.raises(InvalidSession):
                await sessions.authenticate(refresh_only.access_token)
            for invalid in ("", "x" * 44, "!" * 43, "x" * 43, other.access_token):
                assert (await sessions.refresh(invalid)).status == RefreshStatus.INVALID
            with pytest.raises(InvalidSession):
                await sessions.authenticate(other.refresh_token)

    asyncio.run(run())


def test_user_wide_revocation_audit_rollback_and_concurrent_issuance() -> None:
    async def run() -> None:
        async with database() as fixture, service(fixture) as sessions:
            owner = async_sessionmaker(fixture.engine)
            async with owner.begin() as session:
                session.add(
                    Membership(
                        user_id=fixture.users[0],
                        organization_id=fixture.organizations[1],
                        role="VIEWER",
                    )
                )
            first = await sessions.issue(fixture.identity())
            across_org = await sessions.issue(
                VerifiedIdentity(fixture.users[0], fixture.organizations[1])
            )
            unrelated = await sessions.issue(fixture.identity(1))
            async with owner.begin() as session:
                await session.execute(
                    text(f"REVOKE INSERT ON audit_events FROM {fixture.quoted_role}")
                )
            with pytest.raises(DBAPIError):
                await sessions.revoke_user(fixture.identity())
            assert await sessions.authenticate(first.access_token) == fixture.identity()
            async with owner.begin() as session:
                user = await session.get(User, fixture.users[0])
                assert user is not None and user.auth_revision == 1
                await session.execute(
                    text(f"GRANT INSERT ON audit_events TO {fixture.quoted_role}")
                )
            outcomes = await asyncio.wait_for(
                asyncio.gather(
                    sessions.issue(fixture.identity()),
                    sessions.revoke_user(fixture.identity()),
                    return_exceptions=True,
                ),
                timeout=15,
            )
            assert outcomes[1] is None
            assert isinstance(outcomes[0], SessionSecrets | AccessDenied)
            for token in (first.access_token, across_org.access_token):
                with pytest.raises(InvalidSession):
                    await sessions.authenticate(token)
            if isinstance(outcomes[0], SessionSecrets):
                with pytest.raises(InvalidSession):
                    await sessions.authenticate(outcomes[0].access_token)
            assert await sessions.authenticate(unrelated.access_token) == fixture.identity(1)
            with pytest.raises(AccessDenied):
                await sessions.issue(fixture.identity())
            fresh_identity = VerifiedIdentity(fixture.users[0], fixture.organizations[0], 2)
            fresh = await sessions.issue(fresh_identity)
            assert await sessions.authenticate(fresh.access_token) == fresh_identity
            async with owner() as session:
                events = list(
                    await session.scalars(
                        select(AuditEvent).where(
                            AuditEvent.action == "auth.sessions.revoked",
                            AuditEvent.resource_id == fixture.users[0],
                        )
                    )
                )
                assert len(events) == 1
                assert events[0].actor_membership_id == fixture.memberships[0]
                assert events[0].organization_id == fixture.organizations[0]

    asyncio.run(run())
