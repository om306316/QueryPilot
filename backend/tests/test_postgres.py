import asyncio
import os
from uuid import UUID

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from kombu.exceptions import OperationalError
from sqlalchemy import delete, inspect, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.models import OutboxEvent, SystemJob
from backend.app.services.system_jobs import complete_smoke_job, enqueue_smoke_job
from backend.app.workers.outbox import publish_batch

DATABASE_URL = os.environ.get("QUERYPILOT_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not DATABASE_URL,
    reason="Set QUERYPILOT_TEST_DATABASE_URL to a migrated disposable PostgreSQL DB",
)


def test_migration_and_postgres_outbox() -> None:
    async def run() -> None:
        assert DATABASE_URL is not None
        engine = create_async_engine(DATABASE_URL, hide_parameters=True)
        try:
            async with engine.connect() as connection:
                version = await connection.scalar(text("SELECT version_num FROM alembic_version"))
                assert (
                    version
                    == ScriptDirectory.from_config(Config("backend/alembic.ini")).get_current_head()
                )
                tables = await connection.run_sync(lambda conn: inspect(conn).get_table_names())
                assert {"system_jobs", "outbox_events"} <= set(tables)
            sessions = async_sessionmaker(engine, expire_on_commit=False)
            async with sessions.begin() as session:
                job_id = await enqueue_smoke_job(session)
            try:

                def unavailable(event_id: UUID, job_id: UUID) -> None:
                    raise OperationalError("simulated broker outage")

                async with sessions.begin() as session:
                    assert await publish_batch(session, unavailable) == 0
                async with sessions() as session:
                    event = await session.scalar(
                        select(OutboxEvent).where(OutboxEvent.job_id == job_id)
                    )
                    assert event is not None and event.published_at is None
                async with sessions.begin() as session:
                    assert await complete_smoke_job(session, job_id)
                    assert not await complete_smoke_job(session, job_id)
            finally:
                async with sessions.begin() as session:
                    await session.execute(delete(OutboxEvent).where(OutboxEvent.job_id == job_id))
                    await session.execute(delete(SystemJob).where(SystemJob.id == job_id))
        finally:
            await engine.dispose()

    asyncio.run(run())
