from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretBytes, model_validator

from ai_engine.intake.contracts import IntakeOutcome
from backend.app.connectors.credentials import (
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialEnvelope,
    CredentialProtectionError,
)
from backend.app.security.authorization import AccessDenied


class OutcomeAction(StrEnum):
    STORED = "analysis.intake.stored"
    READ = "analysis.intake.read"


class OutcomeUnavailable(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Intake outcome is unavailable.")


class OutcomeAlreadyStored(Exception):
    pass


class OutcomeAccountingConflict(Exception):
    def __init__(self) -> None:
        super().__init__("Intake outcome accounting does not match the durable ledger.")


class OutcomeStopConflict(Exception):
    def __init__(self) -> None:
        super().__init__("An analytical candidate cannot close intake authority.")


class OutcomeProtectionError(Exception):
    def __init__(self) -> None:
        super().__init__("Analysis outcome protection failed.")


class IntakeOutcomePayload(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)

    version: Literal["intake-outcome-v1"] = "intake-outcome-v1"
    outcome: IntakeOutcome = Field(repr=False)

    @model_validator(mode="after")
    def bounded_payload(self) -> Self:
        raw = self.model_dump_json().encode("utf-8")
        if len(raw) > 16384:
            raise ValueError("Unsupported intake outcome byte size")
        return self

    def plaintext(self) -> SecretBytes:
        return SecretBytes(self.model_dump_json().encode("utf-8"))


@dataclass(frozen=True)
class OutcomeContext:
    organization_id: UUID
    creator_membership_id: UUID
    job_id: UUID
    lease_token: UUID = field(repr=False)
    outcome_id: UUID
    created_at: datetime

    def associated_data(self) -> bytes:
        try:
            if self.created_at.utcoffset() is None:
                raise OutcomeProtectionError()
            timestamp = self.created_at.astimezone(UTC).isoformat(timespec="microseconds")
        except (OverflowError, ValueError):
            raise OutcomeProtectionError() from None
        return (
            b"QueryPilot/intake-outcome/v1\x00"
            + self.organization_id.bytes
            + self.creator_membership_id.bytes
            + self.job_id.bytes
            + self.lease_token.bytes
            + self.outcome_id.bytes
            + timestamp.encode("ascii")
        )


class OutcomeEncryptor:
    def __init__(self, encryptor: CredentialEncryptor) -> None:
        self._encryptor = encryptor

    async def encrypt(
        self, payload: IntakeOutcomePayload, context: OutcomeContext
    ) -> CredentialEnvelope:
        try:
            return await self._encryptor.encrypt(payload.plaintext(), context)
        except CredentialProtectionError:
            raise OutcomeProtectionError() from None


class OutcomeDecryptor:
    def __init__(self, decryptor: CredentialDecryptor) -> None:
        self._decryptor = decryptor

    async def decrypt(
        self, envelope: CredentialEnvelope, context: OutcomeContext
    ) -> IntakeOutcomePayload:
        try:
            plaintext = await self._decryptor.decrypt(envelope, context)
            payload = IntakeOutcomePayload.model_validate_json(
                plaintext.get_secret_value(), strict=True
            )
            if payload.plaintext().get_secret_value() != plaintext.get_secret_value():
                raise OutcomeProtectionError()
            return payload
        except (CredentialProtectionError, ValueError):
            raise OutcomeProtectionError() from None
