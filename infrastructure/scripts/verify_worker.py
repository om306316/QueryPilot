"""Real Redis -> Celery -> PostgreSQL smoke check for CI and local development."""

import asyncio
import sys
from time import monotonic

from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.core.config import get_settings
from backend.app.core.database import create_database
from backend.app.services.system_jobs import enqueue_smoke_job, get_smoke_status
from backend.app.workers.outbox import publish_batch, send_task


async def verify() -> None:
    engine = create_database(get_settings())
    sessions = async_sessionmaker(engine)
    worker = await asyncio.create_subprocess_exec(
        *[
            sys.executable,
            "-m",
            "celery",
            "-A",
            "backend.app.workers.celery_app:celery_app",
            "worker",
            "--pool=solo",
            "--concurrency=1",
            "--queues=system",
            "--loglevel=WARNING",
            "--without-gossip",
            "--without-mingle",
        ],
    )
    try:
        async with sessions.begin() as session:
            job_id = await enqueue_smoke_job(session)
        async with sessions.begin() as session:
            if await publish_batch(session, send_task) < 1:
                raise RuntimeError("No outbox event was published")
        deadline = monotonic() + 30
        while monotonic() < deadline:
            if worker.returncode is not None:
                raise RuntimeError("Worker exited before completing smoke job")
            async with sessions() as session:
                if await get_smoke_status(session, job_id) == "completed":
                    print("PASS: committed outbox -> Redis -> Celery -> PostgreSQL completion")
                    return
            await asyncio.sleep(0.5)
        raise TimeoutError("Worker failed to complete the smoke job within 30 seconds")
    finally:
        worker.terminate()
        try:
            await asyncio.wait_for(worker.wait(), timeout=10)
        except TimeoutError:
            worker.kill()
            await worker.wait()
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(verify())
