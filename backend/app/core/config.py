from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="QUERYPILOT_", env_file=".env", extra="ignore", hide_input_in_errors=True
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    database_url: SecretStr
    broker_url: SecretStr
    cors_origins: list[str] = Field(default_factory=list)
    dependency_timeout_seconds: float = Field(default=3, gt=0, le=10)
    local_auth_enabled: bool = False
    auth_origin: str | None = None

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: SecretStr) -> SecretStr:
        parsed = urlsplit(value.get_secret_value())
        if (
            parsed.scheme != "postgresql+asyncpg"
            or not parsed.hostname
            or not parsed.path.strip("/")
        ):
            raise ValueError("A PostgreSQL asyncpg database URL with a database name is required")
        return value

    @field_validator("broker_url")
    @classmethod
    def validate_broker_url(cls, value: SecretStr) -> SecretStr:
        parsed = urlsplit(value.get_secret_value())
        if parsed.scheme not in {"redis", "rediss"} or not parsed.hostname:
            raise ValueError("A Redis broker URL is required")
        return value

    @field_validator("cors_origins")
    @classmethod
    def validate_cors_origins(cls, origins: list[str]) -> list[str]:
        for origin in origins:
            parsed = urlsplit(origin)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.netloc
                or parsed.path
                or parsed.query
                or parsed.fragment
                or parsed.username
                or "*" in origin
            ):
                raise ValueError("CORS origins must be exact HTTP(S) origins without paths")
        return origins

    @model_validator(mode="after")
    def validate_production(self) -> "Settings":
        if self.local_auth_enabled:
            if self.environment == "production":
                raise ValueError(
                    "Local authentication is not yet approved for production onboarding"
                )
            if self.auth_origin is None:
                raise ValueError("An exact auth origin is required for local authentication")
            self.validate_cors_origins([self.auth_origin])
            origin = urlsplit(self.auth_origin)
            if origin.scheme == "http" and origin.hostname not in {"localhost", "127.0.0.1", "::1"}:
                raise ValueError("Non-loopback authentication origins require HTTPS")
        if self.environment == "production":
            if self.log_level == "DEBUG":
                raise ValueError("Production debug logging is not permitted")
            if any(not origin.startswith("https://") for origin in self.cors_origins):
                raise ValueError("Production CORS origins require HTTPS")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
