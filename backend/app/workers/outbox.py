import argparse
import asyncio
from collections.abc import Callable
from uuid import UUID

import structlog
from kombu.exceptions import OperationalError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.core.config import get_settings
from backend.app.core.database import create_database
from backend.app.models.system import OutboxEvent, utcnow

logger = structlog.get_logger()


async def publish_batch(
    session: AsyncSession, publish: Callable[[UUID, UUID], None], batch_size: int = 25
) -> int:
    events = (
        await session.scalars(
            select(OutboxEvent)
            .where(OutboxEvent.published_at.is_(None))
            .order_by(OutboxEvent.created_at, OutboxEvent.id)
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        )
    ).all()
    count = 0
    for event in events:
        event.attempts += 1
        try:
            await asyncio.to_thread(publish, event.id, event.job_id)
        except (OperationalError, OSError) as error:
            logger.warning(
                "outbox_publish_failed",
                event_id=str(event.id),
                error_type=type(error).__name__,
                attempt=event.attempts,
            )
            break
        event.published_at = utcnow()
        count += 1
    return count


def send_task(event_id: UUID, job_id: UUID) -> None:
    from backend.app.workers.celery_app import celery_app

    celery_app.send_task(
        "querypilot.system.smoke", args=[str(job_id)], task_id=str(event_id), queue="system"
    )


async def relay(once: bool) -> None:
    from backend.app.observability.logging import configure_logging

    settings = get_settings()
    configure_logging(settings.log_level)
    engine = create_database(settings)
    sessions = async_sessionmaker(engine)
    try:
        while True:
            async with sessions.begin() as session:
                await publish_batch(session, send_task)
            if once:
                return
            await asyncio.sleep(2)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Publish committed internal outbox jobs")
    parser.add_argument("--once", action="store_true")
    asyncio.run(relay(parser.parse_args().once))
