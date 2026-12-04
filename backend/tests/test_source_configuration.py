import base64
import secrets

import httpx
import pytest
from pydantic import ValidationError

from backend.app.main import create_app
from backend.tests.test_foundation import Readiness, settings


def source_config() -> dict[str, object]:
    return {
        "local_auth_enabled": True,
        "auth_origin": "https://test",
        "source_registration_enabled": True,
        "source_wrapping_key": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        "source_allowed_endpoints": [("db.example.com", 5432)],
    }


@pytest.mark.parametrize(
    "overrides",
    [
        {"environment": "production"},
        {"local_auth_enabled": False},
        {"source_wrapping_key": None},
        {"source_wrapping_key": "not-base64"},
        {"source_wrapping_key": base64.b64encode(b"short").decode("ascii")},
        {"source_allowed_endpoints": []},
        {"source_allowed_endpoints": [("127.0.0.1", 5432)]},
        {"source_allowed_endpoints": [("db.example.com", True)]},
        {"source_allowed_endpoints": [("db.example.com", 0)]},
        {"source_allowed_endpoints": [("db.example.com", 5432)] * 101},
    ],
)
def test_source_registration_configuration_fails_closed(overrides: dict[str, object]) -> None:
    config = source_config()
    with pytest.raises(ValidationError) as failure:
        settings(**{**config, **overrides})
    assert str(config["source_wrapping_key"]) not in str(failure.value)


def test_source_registration_config_has_no_default_key_and_canonicalizes_operator_endpoints() -> (
    None
):
    assert settings().source_registration_enabled is False
    config = source_config()
    value = settings(
        **{
            **config,
            "source_allowed_endpoints": [("DB.EXAMPLE.COM.", 5432), ("db.example.com", 5432)],
        }
    )
    assert value.source_allowed_endpoints == [("db.example.com", 5432)]
    assert str(config["source_wrapping_key"]) not in repr(value)


@pytest.mark.anyio
async def test_source_registration_is_unavailable_without_configured_runtime() -> None:
    app = create_app(settings(), Readiness(True))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://test"
        ) as client:
            assert (await client.get("/api/v1/data-sources")).status_code == 404
            platform = (await client.get("/api/v1/platform")).json()["data"]
            assert platform["source_registration_available"] is False
            assert platform["analytics_available"] is False
