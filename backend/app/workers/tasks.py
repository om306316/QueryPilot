import asyncio
from uuid import UUID

import structlog
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.core.config import get_settings
from backend.app.core.database import create_database
from backend.app.services.system_jobs import complete_smoke_job
from backend.app.workers.celery_app import celery_app

logger = structlog.get_logger()


async def run_smoke(job_id: UUID) -> None:
    engine = create_database(get_settings())
    try:
        async with async_sessionmaker(engine).begin() as session:
            changed = await complete_smoke_job(session, job_id)
        logger.info(
            "smoke_job_processed",
            job_id=str(job_id),
            outcome="completed" if changed else "already_complete_or_missing",
        )
    finally:
        await engine.dispose()


def smoke(job_id: str) -> None:
    asyncio.run(run_smoke(UUID(job_id)))


celery_app.task(name="querypilot.system.smoke")(smoke)
