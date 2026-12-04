import asyncio
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from redis.asyncio import Redis
from redis.exceptions import ConnectionError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.api.v1.auth import AuthResources, resources
from backend.app.main import create_app
from backend.app.security.local_auth import LocalAuthService
from backend.app.security.rate_limits import (
    AbuseControlUnavailable,
    RedisRateLimiter,
)
from backend.tests.test_foundation import Readiness, settings


def test_origin_csrf_and_fail_closed_rate_limit_precede_authentication() -> None:
    async def run() -> None:
        config = settings(local_auth_enabled=True, auth_origin="https://test")
        service = Mock(spec=LocalAuthService)
        limiter = Mock()
        limiter.consume = AsyncMock(return_value=0)
        app = create_app(config, Readiness(True))
        auth = AuthResources(config, service, limiter, Mock(spec=async_sessionmaker))
        app.dependency_overrides[resources] = lambda: auth
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="https://test"
            ) as client:
                token = (await client.get("/api/v1/auth/csrf")).json()["data"]["csrf_token"]
                cookie = client.cookies.get("__Host-qp_csrf")
                assert cookie == token
                assert len(token) == 43
                payload = {
                    "email": "analyst@example.com",
                    "password": "a sufficiently long password",
                    "organization_id": "00000000-0000-0000-0000-000000000001",
                }
                for headers in (
                    {},
                    {"Origin": "https://attacker.example", "X-CSRF-Token": token},
                    {"Origin": "https://test"},
                    {"Origin": "https://test", "X-CSRF-Token": "x" * 43},
                ):
                    response = await client.post(
                        "/api/v1/auth/login", json=payload, headers=headers
                    )
                    assert response.status_code == 403
                service.login.assert_not_called()
                limiter.consume.assert_not_called()
                headers = {"Origin": "https://test", "X-CSRF-Token": token}
                limiter.consume.return_value = 31
                response = await client.post("/api/v1/auth/login", json=payload, headers=headers)
                assert response.status_code == 429
                assert response.headers["retry-after"] == "31"
                limiter.consume.side_effect = AbuseControlUnavailable()
                response = await client.post("/api/v1/auth/login", json=payload, headers=headers)
                assert response.status_code == 503
                service.login.assert_not_called()
                assert payload["password"] not in response.text

    asyncio.run(run())


def test_authentication_routes_are_unavailable_by_default() -> None:
    async def run() -> None:
        app = create_app(settings(), Readiness(True))
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                assert (await client.get("/api/v1/auth/csrf")).status_code == 404
                assert (await client.get("/api/v1/auth/me")).status_code == 404

    asyncio.run(run())


def test_redis_rate_limit_rejects_bad_backend_results_and_outages() -> None:
    async def run() -> None:
        redis = Mock(spec=Redis)
        script = AsyncMock(return_value=0)
        redis.register_script.return_value = script
        limiter = RedisRateLimiter(redis)
        assert await limiter.consume("sensitive-identity") == 0
        assert "sensitive-identity" not in repr(script.call_args)
        script.return_value = "invalid"
        with pytest.raises(AbuseControlUnavailable):
            await limiter.consume("subject")
        script.side_effect = ConnectionError("do-not-disclose")
        with pytest.raises(AbuseControlUnavailable):
            await limiter.consume("subject")

    asyncio.run(run())
