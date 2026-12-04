import argparse
import asyncio
from uuid import UUID

from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.core.config import get_settings
from backend.app.core.database import create_database
from backend.app.services.system_jobs import enqueue_smoke_job, get_smoke_status


async def main(job_id: UUID | None) -> None:
    engine = create_database(get_settings())
    try:
        async with async_sessionmaker(engine).begin() as session:
            if job_id is None:
                print(await enqueue_smoke_job(session))
            else:
                status = await get_smoke_status(session, job_id)
                if status is None:
                    raise SystemExit("Job not found")
                print(status)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Internal deployment smoke jobs (no user data)")
    parser.add_argument("--status", type=UUID)
    asyncio.run(main(parser.parse_args().status))
