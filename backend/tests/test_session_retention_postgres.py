import asyncio
from datetime import timedelta

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.models import AuditEvent, AuthSession, SessionToken
from backend.app.models.system import utcnow
from backend.app.security.sessions import SessionService
from backend.app.services.session_retention import prune_expired_sessions
from backend.tests.tenant_database import DATABASE_URL, database

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


def test_retention_bounds_skips_locks_and_preserves_live_replay_history_and_audit() -> None:
    async def run() -> None:
        async with database() as fixture:
            sessions = async_sessionmaker(fixture.engine, expire_on_commit=False)
            auth = SessionService(sessions)
            active = await auth.issue(fixture.identity())
            rotated = await auth.refresh(active.refresh_token)
            assert rotated.secrets is not None
            revoked = await auth.issue(fixture.identity(1))
            await auth.logout(revoked.refresh_token)
            expired = [
                await auth.issue(fixture.identity()),
                await auth.issue(fixture.identity(1)),
            ]
            async with sessions.begin() as session:
                await session.execute(
                    update(AuthSession)
                    .where(AuthSession.id.in_([item.session_id for item in expired]))
                    .values(expires_at=utcnow() - timedelta(days=1))
                )
                audit_count = await session.scalar(select(func.count()).select_from(AuditEvent))
            # Use a second pool: the fixture intentionally has only one connection.
            async with fixture.engine.connect() as locked:
                transaction = await locked.begin()
                try:
                    await locked.execute(
                        select(AuthSession)
                        .where(AuthSession.id == expired[0].session_id)
                        .with_for_update()
                    )
                    assert DATABASE_URL is not None
                    engine = create_async_engine(DATABASE_URL, hide_parameters=True)
                    try:
                        maintenance = async_sessionmaker(engine)
                        async with maintenance.begin() as session:
                            assert (
                                await prune_expired_sessions(session, cutoff=utcnow(), batch_size=1)
                                == 1
                            )
                        async with maintenance.begin() as session:
                            assert (
                                await prune_expired_sessions(session, cutoff=utcnow(), batch_size=1)
                                == 0
                            )
                    finally:
                        await engine.dispose()
                finally:
                    await transaction.rollback()
            async with sessions.begin() as session:
                assert await prune_expired_sessions(session, cutoff=utcnow(), batch_size=1) == 1
            async with sessions.begin() as session:
                assert await prune_expired_sessions(session, cutoff=utcnow()) == 0
                assert await session.get(AuthSession, active.session_id) is not None
                assert await session.get(AuthSession, revoked.session_id) is not None
                tokens = list(
                    await session.scalars(
                        select(SessionToken).where(SessionToken.session_id == active.session_id)
                    )
                )
                assert len(tokens) == 2
                assert any(token.consumed_at is not None for token in tokens)
                assert not list(
                    await session.scalars(
                        select(SessionToken).where(
                            SessionToken.session_id.in_([item.session_id for item in expired])
                        )
                    )
                )
                assert (
                    await session.scalar(select(func.count()).select_from(AuditEvent))
                    == audit_count
                )
            assert await auth.authenticate(rotated.secrets.access_token) == fixture.identity()

    asyncio.run(run())
