import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretBytes, SecretStr, field_validator

from ai_engine.providers.settings import ModelProviderSettings
from backend.app.connectors.credentials import (
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialEnvelope,
    CredentialProtectionError,
)
from backend.app.security.model_policy import ProviderProfile


class ModelCredentialAction(StrEnum):
    REGISTERED = "model.credential.registered"
    RESOLVED = "model.credential.resolved"
    METRIC_RESOLVED = "model.credential.metric_resolved"


class ModelCredentialProtectionError(Exception):
    def __init__(self) -> None:
        super().__init__("Model credential protection failed.")


class ModelKeyAlreadyResolved(Exception):
    def __init__(self) -> None:
        super().__init__("Model key resolution cannot be repeated.")


class ModelCredentialPayload(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    version: Literal["model-credential-v1"] = "model-credential-v1"
    profile: ProviderProfile
    api_key: SecretStr = Field(repr=False)
    deadline_seconds: float = Field(ge=0.05, le=120.0, allow_inf_nan=False)

    @field_validator("api_key")
    @classmethod
    def valid_key(cls, key: SecretStr) -> SecretStr:
        ModelProviderSettings.valid_key(key)
        return key

    def plaintext(self) -> SecretBytes:
        return SecretBytes(
            json.dumps(
                {
                    "version": self.version,
                    "profile": self.profile.model_dump(mode="json"),
                    "api_key": self.api_key.get_secret_value(),
                    "deadline_seconds": self.deadline_seconds,
                },
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        )


@dataclass(frozen=True)
class ModelCredentialContext:
    organization_id: UUID
    creator_membership_id: UUID
    credential_id: UUID
    created_at: datetime

    def associated_data(self) -> bytes:
        try:
            if self.created_at.utcoffset() is None:
                raise ModelCredentialProtectionError()
            timestamp = self.created_at.astimezone(UTC).isoformat(timespec="microseconds")
        except (ValueError, OverflowError):
            raise ModelCredentialProtectionError() from None
        return (
            b"QueryPilot/model-credential/v1\x00"
            + self.organization_id.bytes
            + self.creator_membership_id.bytes
            + self.credential_id.bytes
            + timestamp.encode("ascii")
        )


class ModelKeyEncryptor:
    def __init__(self, encryptor: CredentialEncryptor) -> None:
        self._encryptor = encryptor

    async def encrypt(
        self, payload: ModelCredentialPayload, context: ModelCredentialContext
    ) -> CredentialEnvelope:
        if payload.profile.credential_version_id != context.credential_id:
            raise ModelCredentialProtectionError()
        try:
            return await self._encryptor.encrypt(payload.plaintext(), context)
        except CredentialProtectionError:
            raise ModelCredentialProtectionError() from None


class ModelKeyDecryptor:
    def __init__(self, decryptor: CredentialDecryptor) -> None:
        self._decryptor = decryptor

    async def decrypt(
        self, envelope: CredentialEnvelope, context: ModelCredentialContext
    ) -> ModelCredentialPayload:
        try:
            plaintext = await self._decryptor.decrypt(envelope, context)
            payload = ModelCredentialPayload.model_validate_json(
                plaintext.get_secret_value(), strict=True
            )
            if (
                payload.plaintext().get_secret_value() != plaintext.get_secret_value()
                or payload.profile.credential_version_id != context.credential_id
            ):
                raise ModelCredentialProtectionError()
            return payload
        except (CredentialProtectionError, ValueError):
            raise ModelCredentialProtectionError() from None


@dataclass(frozen=True)
class ModelKeyReceipt:
    profile: ProviderProfile
    expires_at: datetime


@dataclass(frozen=True)
class ResolvedModelKey:
    credential_version_id: UUID
    expires_at: datetime
    settings: ModelProviderSettings = field(repr=False)


@dataclass(frozen=True)
class ResolvedMetricModelKey:
    credential_version_id: UUID
    expires_at: datetime
    settings: ModelProviderSettings = field(repr=False)
    metric_consent_id: UUID
    scope: Literal["question_and_single_metric_definition"] = (
        "question_and_single_metric_definition"
    )
