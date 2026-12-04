import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID, uuid4

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from backend.app.core.config import Settings
from backend.app.main import create_app
from backend.app.observability.logging import SafeServerErrors, allowlisted_fields


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@asynccontextmanager
async def client_for(config: Settings, readiness: "Readiness") -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(config, readiness)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            yield client


def settings(**overrides: object) -> Settings:
    values = {
        "database_url": "postgresql+asyncpg://test:secret@localhost/querypilot",
        "broker_url": "redis://localhost:6379/0",
        "environment": "test",
        **overrides,
    }
    return Settings(_env_file=None, **values)


class Readiness:
    def __init__(self, value: bool) -> None:
        self.value = value

    async def ready(self) -> bool:
        return self.value


@pytest.mark.parametrize("ready, expected", [(True, 200), (False, 503)])
@pytest.mark.anyio
async def test_readiness_and_platform_contract(ready: bool, expected: int) -> None:
    async with client_for(settings(), Readiness(ready)) as client:
        response = await client.get("/health/ready")
        assert response.status_code == expected
        assert response.json()["data"]["status"] == ("ready" if ready else "not_ready")
        UUID(response.headers["x-request-id"])
        platform = (await client.get("/api/v1/platform")).json()
        assert platform["data"]["analytics_available"] is False
        assert platform["data"]["milestone"] == "foundation"
        assert platform["data"]["authentication_available"] is False
        assert (await client.get("/health/live")).status_code == 200
        response = await client.post("/api/v1/analytics/query", json={"question": "SELECT 1"})
        assert response.status_code == 404


@pytest.mark.anyio
async def test_correlation_and_error_response_do_not_echo_inputs() -> None:
    async with client_for(settings(), Readiness(True)) as client:
        request_id = str(uuid4())
        response = await client.get(
            "/missing?password=do-not-echo", headers={"X-Request-ID": request_id}
        )
        assert response.status_code == 404
        assert response.json()["meta"]["request_id"] == request_id
        assert response.headers["x-request-id"] == request_id
        assert "do-not-echo" not in response.text
        invalid = await client.get("/health/live", headers={"X-Request-ID": "not-a-uuid"})
        UUID(invalid.headers["x-request-id"])
        assert invalid.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "overrides",
    [
        {"database_url": "sqlite:///unsafe.db"},
        {"broker_url": "http://localhost"},
        {"cors_origins": ["*"]},
        {"cors_origins": ["https://example.com/path"]},
        {"environment": "production", "log_level": "DEBUG"},
        {"environment": "production", "cors_origins": ["http://example.com"]},
        {"local_auth_enabled": True},
        {"local_auth_enabled": True, "auth_origin": "http://example.com"},
        {"local_auth_enabled": True, "auth_origin": "https://example.com/path"},
        {
            "environment": "production",
            "local_auth_enabled": True,
            "auth_origin": "https://example.com",
        },
    ],
)
def test_configuration_rejects_unsafe_values(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        settings(**overrides)


def test_settings_hide_secrets_and_logs_allowlist_metadata() -> None:
    config = settings()
    assert isinstance(config.database_url, SecretStr)
    assert "test:secret" not in repr(config)
    record = allowlisted_fields(
        None,
        "info",
        {
            "event": "test",
            "request_id": "id",
            "password": "do-not-log",
            "sql": "SELECT sensitive",
            "authorization": "Bearer token",
            "nested": {"secret": "value"},
        },
    )
    serialized = json.dumps(record)
    assert "do-not-log" not in serialized
    assert "sensitive" not in serialized
    assert "token" not in serialized
    assert record == {"event": "test", "request_id": "id"}


def test_server_error_trace_cannot_log_exception_secrets() -> None:
    error = ValueError("sensitive-password-diagnostic")
    record = logging.LogRecord(
        "uvicorn.error",
        logging.ERROR,
        __file__,
        1,
        "Server error",
        (),
        (ValueError, error, None),
    )
    assert SafeServerErrors().filter(record)
    assert "sensitive-password-diagnostic" not in logging.Formatter().format(record)
    assert "ValueError" in record.getMessage()
    assert record.exc_info is None


@pytest.mark.anyio
async def test_production_hides_api_documentation() -> None:
    async with client_for(settings(environment="production"), Readiness(True)) as client:
        assert (await client.get("/openapi.json")).status_code == 404
        assert (await client.get("/docs")).status_code == 404
