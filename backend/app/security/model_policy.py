from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ai_engine.providers.settings import ModelProviderSettings, ProviderKind
from backend.app.security.authorization import AccessDenied


class ModelPolicyAction(StrEnum):
    REGISTERED = "model.profile.registered"
    REVOKED = "model.profile.revoked"
    CONSENTED = "model.question.consented"
    METRIC_CONSENTED = "model.metric.consented"
    METRIC_RESOLVED = "model.metric.resolved"


class ModelPolicyUnavailable(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Model policy is unavailable or stale.")


class ModelPolicyConflict(Exception):
    def __init__(self) -> None:
        super().__init__("Model policy conflicts with its immutable configuration.")


class ProviderProfile(BaseModel):
    """Secret-free configuration reference, not a resolved credential or dispatch capability."""

    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    version: Literal["provider-profile-v1"] = "provider-profile-v1"
    provider: ProviderKind
    model_reference: str = Field(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
        repr=False,
    )
    credential_version_id: UUID
    azure_resource: str | None = Field(
        default=None,
        min_length=3,
        max_length=63,
        pattern=r"^[a-z0-9][a-z0-9-]*[a-z0-9]$",
        repr=False,
    )
    azure_api_version: Literal["2024-10-21"] | None = None

    @model_validator(mode="after")
    def coherent_target(self) -> Self:
        if self.provider == ProviderKind.OPENAI:
            if self.azure_resource is not None or self.azure_api_version is not None:
                raise ValueError("OpenAI profiles cannot include Azure configuration")
        elif (
            self.azure_resource is None
            or self.azure_api_version is None
            or len(self.model_reference) > 64
            or any(
                character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"
                for character in self.model_reference
            )
        ):
            raise ValueError("Azure profiles require an exact resource, deployment and API version")
        return self

    def require_configuration(
        self, settings: ModelProviderSettings, credential_version_id: UUID
    ) -> None:
        if (
            not settings.enabled
            or settings.api_key is None
            or credential_version_id != self.credential_version_id
        ):
            raise ModelPolicyUnavailable()
        if self.provider == ProviderKind.OPENAI:
            matches = settings.provider == self.provider and settings.model == self.model_reference
        else:
            matches = (
                settings.provider == self.provider
                and settings.azure_deployment == self.model_reference
                and settings.azure_resource == self.azure_resource
                and settings.azure_api_version == self.azure_api_version
            )
        if not matches:
            raise ModelPolicyUnavailable()

    @classmethod
    def from_settings(
        cls, settings: ModelProviderSettings, credential_version_id: UUID
    ) -> "ProviderProfile":
        if not settings.enabled or settings.api_key is None:
            raise ModelPolicyUnavailable()
        if settings.provider == ProviderKind.OPENAI and settings.model is not None:
            return cls(
                provider=settings.provider,
                model_reference=settings.model,
                credential_version_id=credential_version_id,
            )
        if (
            settings.provider == ProviderKind.AZURE_OPENAI
            and settings.azure_deployment is not None
            and settings.azure_resource is not None
        ):
            return cls(
                provider=settings.provider,
                model_reference=settings.azure_deployment,
                credential_version_id=credential_version_id,
                azure_resource=settings.azure_resource,
                azure_api_version=settings.azure_api_version,
            )
        raise ModelPolicyUnavailable()


@dataclass(frozen=True)
class ProfileReceipt:
    id: UUID
    expires_at: datetime


@dataclass(frozen=True)
class QuestionConsent:
    id: UUID
    request_id: UUID
    profile_id: UUID
    expires_at: datetime
    scope: Literal["question_text_only"] = "question_text_only"
