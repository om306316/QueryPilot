import hashlib
from typing import Protocol

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError

logger = structlog.get_logger()

_CONSUME = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
local ttl = redis.call('TTL', KEYS[1])
if ttl < 0 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
    ttl = tonumber(ARGV[1])
end
if count > tonumber(ARGV[2]) then return math.max(ttl, 1) end
return 0
"""


class AbuseControlUnavailable(Exception):
    pass


class RateLimiter(Protocol):
    async def consume(self, subject: str) -> int: ...


class RedisRateLimiter:
    def __init__(self, redis: Redis, *, namespace: str = "qp:auth", limit: int = 10) -> None:
        self._script = redis.register_script(_CONSUME)
        self._namespace = namespace
        self._limit = limit

    async def consume(self, subject: str) -> int:
        key = f"{self._namespace}:{hashlib.sha256(subject.encode('utf-8')).hexdigest()}"
        try:
            result = await self._script(keys=[key], args=[60, self._limit])
        except RedisError as error:
            logger.warning(
                "dependency_unavailable", dependency="rate_limit", error_type=type(error).__name__
            )
            raise AbuseControlUnavailable("Abuse control is unavailable.") from None
        if not isinstance(result, int):
            raise AbuseControlUnavailable("Abuse control returned an invalid response.")
        return result
