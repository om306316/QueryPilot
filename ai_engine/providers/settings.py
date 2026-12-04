import re
from enum import StrEnum
from typing import Literal, Self

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ProviderKind(StrEnum):
    OPENAI = "openai"
    AZURE_OPENAI = "azure_openai"


class ModelProviderSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="QUERYPILOT_LLM_", extra="ignore", frozen=True, hide_input_in_errors=True
    )

    enabled: bool = False
    provider: ProviderKind | None = None
    api_key: SecretStr | None = Field(default=None, repr=False)
    model: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    azure_resource: str | None = Field(
        default=None, min_length=3, max_length=63, pattern=r"^[a-z0-9][a-z0-9-]*[a-z0-9]$"
    )
    azure_deployment: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    azure_api_version: Literal["2024-10-21"] = "2024-10-21"
    deadline_seconds: float = Field(default=30.0, ge=0.05, le=120.0, allow_inf_nan=False)

    @field_validator("api_key")
    @classmethod
    def valid_key(cls, key: SecretStr | None) -> SecretStr | None:
        if key is not None and (
            not 1 <= len(key.get_secret_value()) <= 4096
            or re.fullmatch(r"[!-~]+", key.get_secret_value(), flags=re.ASCII) is None
        ):
            raise ValueError("Provider key must be bounded printable ASCII without whitespace")
        return key

    @model_validator(mode="after")
    def active_configuration(self) -> Self:
        if self.enabled and (
            self.provider is None
            or self.api_key is None
            or (self.provider == ProviderKind.OPENAI and self.model is None)
            or (
                self.provider == ProviderKind.AZURE_OPENAI
                and (self.azure_resource is None or self.azure_deployment is None)
            )
        ):
            raise ValueError("Enabled provider requires its complete explicit configuration")
        return self
