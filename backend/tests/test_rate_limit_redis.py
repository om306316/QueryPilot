import asyncio
import hashlib
import os
from uuid import uuid4

import pytest
from redis.asyncio import Redis

from backend.app.security.rate_limits import RedisRateLimiter

REDIS_URL = os.environ.get("QUERYPILOT_TEST_REDIS_URL")
pytestmark = pytest.mark.skipif(not REDIS_URL, reason="Requires an explicit disposable Redis URL")


def test_atomic_limit_under_concurrent_requests_and_bounded_retention() -> None:
    async def run() -> None:
        assert REDIS_URL is not None
        redis = Redis.from_url(REDIS_URL, socket_connect_timeout=3, socket_timeout=3)
        namespace = f"qp:test:{uuid4().hex}"
        key = f"{namespace}:{hashlib.sha256(b'subject').hexdigest()}"
        try:
            limiter = RedisRateLimiter(redis, namespace=namespace, limit=3)
            results = await asyncio.gather(*(limiter.consume("subject") for _ in range(10)))
            assert results.count(0) == 3
            assert all(1 <= value <= 60 for value in results if value)
            assert 1 <= await redis.ttl(key) <= 60
        finally:
            await redis.delete(key)
            await redis.aclose()

    asyncio.run(run())
