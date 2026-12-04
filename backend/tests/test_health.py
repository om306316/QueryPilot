import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest
from asyncpg.exceptions import InvalidPasswordError
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.app.services.health import HealthService


@pytest.mark.parametrize(
    "error", [InvalidPasswordError("sensitive-password-diagnostic"), OSError("connection refused")]
)
def test_raw_driver_connection_failure_returns_not_ready(error: Exception) -> None:
    engine = MagicMock(spec=AsyncEngine)
    engine.connect.return_value.__aenter__.side_effect = error
    broker = AsyncMock(spec=Redis)
    broker.ping = AsyncMock(return_value=True)
    service = HealthService(engine, broker, 1)
    assert asyncio.run(service.ready()) is False
