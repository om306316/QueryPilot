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
from backend.app.connectors.postgres_catalog import SourceCatalogRejected
from backend.app.connectors.postgres_row_scope import SourceRowScope, SourceRowScopeRejected
from backend.app.security.authorization import AccessDenied


class SourceMappingAction(StrEnum):
    ATTESTED = "source.row_mapping.attested"
    REVOKED = "source.row_mapping.revoked"
    READ = "source.row_mapping.read"


class SourceMappingUnavailable(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Source tenant mapping is unavailable.")


class SourceMappingProtectionError(Exception):
    def __init__(self) -> None:
        super().__init__("Source tenant mapping protection failed.")


class SourceMappingPayload(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)
    version: Literal["source-row-mapping-v1"] = "source-row-mapping-v1"
    source_id: UUID
    catalog_version_id: UUID
    credential_version_id: UUID
    selection: SourceRowScope = Field(repr=False)

    @model_validator(mode="after")
    def valid_scope(self) -> Self:
        try:
            self.selection.validate()
        except (SourceCatalogRejected, SourceRowScopeRejected):
            raise ValueError("Unsupported source row mapping") from None
        return self

    def plaintext(self) -> SecretBytes:
        return SecretBytes(self.model_dump_json().encode("utf-8"))


@dataclass(frozen=True)
class SourceMappingContext:
    organization_id: UUID
    creator_membership_id: UUID
    mapping_id: UUID
    source_id: UUID
    catalog_version_id: UUID
    credential_version_id: UUID
    created_at: datetime

    def associated_data(self) -> bytes:
        if self.created_at.utcoffset() is None:
            raise SourceMappingProtectionError()
        return (
            b"QueryPilot/source-row-mapping/v1\x00"
            + b"".join(
                identifier.bytes
                for identifier in (
                    self.organization_id,
                    self.creator_membership_id,
                    self.mapping_id,
                    self.source_id,
                    self.catalog_version_id,
                    self.credential_version_id,
                )
            )
            + self.created_at.astimezone(UTC).isoformat(timespec="microseconds").encode("ascii")
        )


def _pins(payload: SourceMappingPayload, context: SourceMappingContext) -> None:
    if (
        payload.source_id != context.source_id
        or payload.catalog_version_id != context.catalog_version_id
        or payload.credential_version_id != context.credential_version_id
    ):
        raise SourceMappingProtectionError()


class SourceMappingEncryptor:
    def __init__(self, encryptor: CredentialEncryptor) -> None:
        self._encryptor = encryptor

    async def encrypt(
        self, payload: SourceMappingPayload, context: SourceMappingContext
    ) -> CredentialEnvelope:
        try:
            canonical = SourceMappingPayload.model_validate_json(
                payload.plaintext().get_secret_value(), strict=True
            )
            _pins(canonical, context)
            return await self._encryptor.encrypt(canonical.plaintext(), context)
        except (CredentialProtectionError, ValueError, OverflowError):
            raise SourceMappingProtectionError() from None


class SourceMappingDecryptor:
    def __init__(self, decryptor: CredentialDecryptor) -> None:
        self._decryptor = decryptor

    async def decrypt(
        self, envelope: CredentialEnvelope, context: SourceMappingContext
    ) -> SourceMappingPayload:
        try:
            plaintext = await self._decryptor.decrypt(envelope, context)
            payload = SourceMappingPayload.model_validate_json(
                plaintext.get_secret_value(), strict=True
            )
            _pins(payload, context)
            if payload.plaintext() != plaintext:
                raise SourceMappingProtectionError()
            return payload
        except (CredentialProtectionError, ValueError, OverflowError):
            raise SourceMappingProtectionError() from None
