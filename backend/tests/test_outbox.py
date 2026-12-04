import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

from kombu.exceptions import OperationalError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.app.models import Base, OutboxEvent, SystemJob
from backend.app.services.system_jobs import complete_smoke_job, enqueue_smoke_job, get_smoke_status
from backend.app.workers.outbox import publish_batch


@asynccontextmanager
async def database() -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine("sqlite+aiosqlite://")
    try:
        async with engine.begin() as connection:
            await connection.run_sync(
                lambda connection: Base.metadata.create_all(
                    connection, tables=[SystemJob.__table__, OutboxEvent.__table__]
                )
            )
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()


def test_committed_job_survives_broker_failure_and_duplicate_delivery() -> None:
    async def run() -> None:
        async with database() as sessions:
            async with sessions.begin() as session:
                job_id = await enqueue_smoke_job(session)

            def unavailable(event_id: UUID, job_id: UUID) -> None:
                raise OperationalError("broker unavailable")

            async with sessions.begin() as session:
                assert await publish_batch(session, unavailable) == 0
            async with sessions() as session:
                event = (await session.scalars(select(OutboxEvent))).one()
                assert event.published_at is None
                assert event.attempts == 1
                assert await get_smoke_status(session, job_id) == "queued"

            delivered: list[UUID] = []

            def publish(event_id: UUID, job_id: UUID) -> None:
                delivered.append(job_id)

            async with sessions.begin() as session:
                assert await publish_batch(session, publish) == 1
            async with sessions.begin() as session:
                assert await publish_batch(session, publish) == 0
                assert await complete_smoke_job(session, job_id)
            async with sessions.begin() as session:
                assert not await complete_smoke_job(session, job_id)
                assert await get_smoke_status(session, job_id) == "completed"
            assert delivered == [job_id]

    asyncio.run(run())


def test_rolled_back_job_has_no_outbox_event() -> None:
    async def run() -> None:
        async with database() as sessions:
            async with sessions() as session:
                job_id = await enqueue_smoke_job(session)
                await session.rollback()
            async with sessions() as session:
                assert await get_smoke_status(session, job_id) is None
                assert (await session.scalars(select(OutboxEvent))).all() == []

    asyncio.run(run())
