import base64
import binascii
from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, StrictInt, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from backend.app.connectors.network import SourceNetworkDenied, configured_endpoint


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
    source_registration_enabled: bool = False
    catalog_metadata_enabled: bool = False
    question_submission_enabled: bool = False
    intake_registration_enabled: bool = False
    semantic_catalog_enabled: bool = False
    showcase_enabled: bool = False
    question_wrapping_key: SecretStr | None = None
    source_wrapping_key: SecretStr | None = None
    source_allowed_endpoints: list[tuple[str, StrictInt]] = Field(
        default_factory=list, max_length=100
    )

    @field_validator("source_wrapping_key", "question_wrapping_key")
    @classmethod
    def validate_source_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            try:
                decoded = base64.b64decode(value.get_secret_value(), validate=True)
            except (ValueError, binascii.Error):
                raise ValueError("Wrapping key must be base64-encoded 256-bit material") from None
            if len(decoded) != 32:
                raise ValueError("Wrapping key must be base64-encoded 256-bit material")
        return value

    @field_validator("source_allowed_endpoints")
    @classmethod
    def validate_source_endpoints(cls, value: list[tuple[str, int]]) -> list[tuple[str, int]]:
        endpoints = frozenset(value)
        try:
            return sorted(
                {
                    configured_endpoint(host, port, allowed_endpoints=endpoints)
                    for host, port in endpoints
                }
            )
        except SourceNetworkDenied:
            raise ValueError("Source endpoint allowlist is invalid") from None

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
        if self.showcase_enabled and self.environment == "production":
            raise ValueError("Synthetic showcase is development-only")
        if self.semantic_catalog_enabled and (
            self.environment == "production" or not self.local_auth_enabled
        ):
            raise ValueError("Semantic catalog requires development authentication")
        if self.intake_registration_enabled and (
            self.environment == "production" or not self.local_auth_enabled
        ):
            raise ValueError("Intake registration requires development authentication")
        if self.question_submission_enabled and (
            self.environment == "production"
            or not self.local_auth_enabled
            or self.question_wrapping_key is None
        ):
            raise ValueError(
                "Question submission requires development authentication and an explicit key"
            )
        if self.catalog_metadata_enabled and (
            self.environment == "production" or not self.local_auth_enabled
        ):
            raise ValueError("Catalog metadata delivery requires development authentication")
        if self.source_registration_enabled and (
            self.environment == "production"
            or not self.local_auth_enabled
            or self.source_wrapping_key is None
            or not self.source_allowed_endpoints
        ):
            raise ValueError(
                "Source registration requires development authentication, "
                "an explicit key and endpoint allowlist"
            )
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
