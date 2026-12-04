import asyncio

import structlog
from asyncpg.exceptions import PostgresError
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

logger = structlog.get_logger()


class HealthService:
    def __init__(self, engine: AsyncEngine, broker: Redis, timeout: float) -> None:
        self.engine = engine
        self.broker = broker
        self.timeout = timeout

    async def database_ready(self) -> bool:
        try:
            async with asyncio.timeout(self.timeout), self.engine.connect() as connection:
                # The migration stamp and tables must exist; SELECT 1 alone is not readiness.
                await connection.execute(text("SELECT version_num FROM alembic_version"))
                await connection.execute(text("SELECT id FROM system_jobs LIMIT 0"))
                await connection.execute(text("SELECT id FROM outbox_events LIMIT 0"))
            return True
        except (SQLAlchemyError, PostgresError, OSError, TimeoutError) as error:
            logger.warning(
                "dependency_unavailable", dependency="database", error_type=type(error).__name__
            )
            return False

    async def broker_ready(self) -> bool:
        try:
            async with asyncio.timeout(self.timeout):
                await self.broker.ping()
            return True
        except (RedisError, OSError, TimeoutError) as error:
            logger.warning(
                "dependency_unavailable", dependency="broker", error_type=type(error).__name__
            )
            return False

    async def ready(self) -> bool:
        results = await asyncio.gather(self.database_ready(), self.broker_ready())
        return all(results)
