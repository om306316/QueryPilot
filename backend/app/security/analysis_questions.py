from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretBytes, model_validator

from backend.app.connectors.credentials import (
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialEnvelope,
    CredentialProtectionError,
)
from backend.app.security.authorization import AccessDenied


class QuestionAction(StrEnum):
    CREATED = "analysis.question.created"
    READ = "analysis.question.read"
    REQUEST_REGISTERED = "analysis.request.registered"


class QuestionUnavailable(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Analysis question is unavailable.")


class QuestionCapacityExceeded(Exception):
    pass


class QuestionProtectionError(Exception):
    def __init__(self) -> None:
        super().__init__("Analysis question protection failed.")


class QuestionPayload(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)

    version: Literal["question-v1"] = "question-v1"
    question: str = Field(min_length=1, max_length=8192, repr=False)

    @model_validator(mode="after")
    def bounded_text(self) -> Self:
        if (
            not self.question.strip()
            or any(
                0xD800 <= ord(character) <= 0xDFFF
                or (ord(character) < 32 and character not in "\t\r\n")
                for character in self.question
            )
            or len(self.model_dump_json().encode("utf-8")) > 16384
        ):
            raise ValueError("Unsupported analysis question text or byte size")
        return self

    def plaintext(self) -> SecretBytes:
        return SecretBytes(self.model_dump_json().encode("utf-8"))


@dataclass(frozen=True)
class QuestionContext:
    organization_id: UUID
    creator_membership_id: UUID
    question_id: UUID
    created_at: datetime

    def associated_data(self) -> bytes:
        try:
            if self.created_at.utcoffset() is None:
                raise QuestionProtectionError()
            timestamp = self.created_at.astimezone(UTC).isoformat(timespec="microseconds")
        except (OverflowError, ValueError):
            raise QuestionProtectionError() from None
        return (
            b"QueryPilot/analysis-question/v1\x00"
            + self.organization_id.bytes
            + self.creator_membership_id.bytes
            + self.question_id.bytes
            + timestamp.encode("ascii")
        )


class QuestionEncryptor:
    def __init__(self, encryptor: CredentialEncryptor) -> None:
        self._encryptor = encryptor

    async def encrypt(
        self, payload: QuestionPayload, context: QuestionContext
    ) -> CredentialEnvelope:
        try:
            return await self._encryptor.encrypt(payload.plaintext(), context)
        except CredentialProtectionError:
            raise QuestionProtectionError() from None


class QuestionDecryptor:
    def __init__(self, decryptor: CredentialDecryptor) -> None:
        self._decryptor = decryptor

    async def decrypt(
        self, envelope: CredentialEnvelope, context: QuestionContext
    ) -> QuestionPayload:
        try:
            plaintext = await self._decryptor.decrypt(envelope, context)
            payload = QuestionPayload.model_validate_json(plaintext.get_secret_value(), strict=True)
            if payload.plaintext().get_secret_value() != plaintext.get_secret_value():
                raise QuestionProtectionError()
            return payload
        except (CredentialProtectionError, ValueError):
            raise QuestionProtectionError() from None
