import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretBytes, model_validator

from ai_engine.sql.explain import (
    ExplainAssessment,
    ExplainRejected,
    classify_explain_estimate,
)
from backend.app.connectors.credentials import (
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialEnvelope,
    CredentialProtectionError,
)

_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)


class SourceProbeObservationProtectionError(Exception):
    def __init__(self) -> None:
        super().__init__("Source probe observation protection failed.")


class SourceProbeEstimatePayload(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    version: Literal["source-probe-estimate-v1"] = "source-probe-estimate-v1"
    sql_sha256: str
    assessment: ExplainAssessment = Field(repr=False)
    status: Literal["requires_current_probe_observation_persistence"] = (
        "requires_current_probe_observation_persistence"
    )

    @model_validator(mode="after")
    def valid_assessment(self) -> Self:
        if (
            _SHA256.fullmatch(self.sql_sha256) is None
            or _SHA256.fullmatch(self.assessment.explain_sha256) is None
        ):
            raise ValueError("Invalid probe digest")
        try:
            disposition, reasons = classify_explain_estimate(
                self.assessment.estimate, self.assessment.policy
            )
        except ExplainRejected:
            raise ValueError("Invalid probe estimate") from None
        if (self.assessment.disposition, self.assessment.reasons) != (disposition, reasons):
            raise ValueError("Probe estimate classification mismatch")
        return self

    def plaintext(self) -> SecretBytes:
        return SecretBytes(self.model_dump_json().encode("utf-8"))


@dataclass(frozen=True)
class SourceProbeObservationContext:
    organization_id: UUID
    creator_membership_id: UUID
    job_id: UUID
    lease_token: UUID
    plan_id: UUID
    probe_id: UUID
    mapping_id: UUID
    source_id: UUID
    catalog_version_id: UUID
    credential_version_id: UUID
    observation_id: UUID
    statement_index: int
    sql_sha256: str
    created_at: datetime
    expires_at: datetime

    def associated_data(self) -> bytes:
        identifiers = (
            self.organization_id,
            self.creator_membership_id,
            self.job_id,
            self.lease_token,
            self.plan_id,
            self.probe_id,
            self.mapping_id,
            self.source_id,
            self.catalog_version_id,
            self.credential_version_id,
            self.observation_id,
        )
        if (
            any(not isinstance(identifier, UUID) for identifier in identifiers)
            or type(self.statement_index) is not int
            or not 0 <= self.statement_index <= 5
            or type(self.sql_sha256) is not str
            or _SHA256.fullmatch(self.sql_sha256) is None
            or not isinstance(self.created_at, datetime)
            or not isinstance(self.expires_at, datetime)
            or self.created_at.utcoffset() is None
            or self.expires_at.utcoffset() is None
            or not timedelta(0) < self.expires_at - self.created_at <= timedelta(hours=1)
        ):
            raise SourceProbeObservationProtectionError()
        return (
            b"QueryPilot/source-probe-observation/v1\x00"
            + b"".join(identifier.bytes for identifier in identifiers)
            + self.statement_index.to_bytes(1, "big")
            + self.sql_sha256.encode("ascii")
            + self.created_at.astimezone(UTC).isoformat(timespec="microseconds").encode("ascii")
            + b"\x00"
            + self.expires_at.astimezone(UTC).isoformat(timespec="microseconds").encode("ascii")
        )


def _pins(payload: SourceProbeEstimatePayload, context: SourceProbeObservationContext) -> None:
    if payload.sql_sha256 != context.sql_sha256:
        raise SourceProbeObservationProtectionError()


class SourceProbeEstimateEncryptor:
    def __init__(self, encryptor: CredentialEncryptor) -> None:
        self._encryptor = encryptor

    async def encrypt(
        self, payload: SourceProbeEstimatePayload, context: SourceProbeObservationContext
    ) -> CredentialEnvelope:
        try:
            canonical = SourceProbeEstimatePayload.model_validate_json(
                payload.plaintext().get_secret_value(), strict=True
            )
            _pins(canonical, context)
            return await self._encryptor.encrypt(canonical.plaintext(), context)
        except (CredentialProtectionError, ValueError, OverflowError):
            raise SourceProbeObservationProtectionError() from None


class SourceProbeEstimateDecryptor:
    def __init__(self, decryptor: CredentialDecryptor) -> None:
        self._decryptor = decryptor

    async def decrypt(
        self, envelope: CredentialEnvelope, context: SourceProbeObservationContext
    ) -> SourceProbeEstimatePayload:
        try:
            plaintext = await self._decryptor.decrypt(envelope, context)
            payload = SourceProbeEstimatePayload.model_validate_json(
                plaintext.get_secret_value(), strict=True
            )
            _pins(payload, context)
            if payload.plaintext() != plaintext:
                raise SourceProbeObservationProtectionError()
            return payload
        except (CredentialProtectionError, ValueError, OverflowError):
            raise SourceProbeObservationProtectionError() from None
