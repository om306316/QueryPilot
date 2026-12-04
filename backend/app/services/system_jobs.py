from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.system import OutboxEvent, SystemJob, utcnow


async def enqueue_smoke_job(session: AsyncSession) -> UUID:
    job = SystemJob()
    session.add(job)
    await session.flush()
    session.add(OutboxEvent(job_id=job.id))
    await session.flush()
    return job.id


async def complete_smoke_job(session: AsyncSession, job_id: UUID) -> bool:
    result = await session.execute(
        update(SystemJob)
        .where(SystemJob.id == job_id, SystemJob.status == "queued")
        .values(status="completed", completed_at=utcnow())
        .returning(SystemJob.id)
    )
    return result.scalar_one_or_none() is not None


async def get_smoke_status(session: AsyncSession, job_id: UUID) -> str | None:
    result = await session.execute(select(SystemJob.status).where(SystemJob.id == job_id))
    return result.scalar_one_or_none()
