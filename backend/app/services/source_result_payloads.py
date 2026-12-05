import math
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from pydantic import SecretBytes

from ai_engine.sql.explain import EstimateDisposition
from backend.app.connectors.credentials import (
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialEnvelope,
    CredentialProtectionError,
)
from backend.app.connectors.postgres_query_reader import MAX_RESULT_BYTES, SourceQueryResult

_CHUNK_BYTES = 16384
_MAX_CHUNKS = MAX_RESULT_BYTES // _CHUNK_BYTES
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}", re.ASCII)
_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)


class SourceResultProtectionError(Exception):
    def __init__(self) -> None:
        super().__init__("Source result protection failed.")


@dataclass(frozen=True)
class SourceResultContext:
    organization_id: UUID
    creator_membership_id: UUID
    job_id: UUID
    lease_token: UUID = field(repr=False)
    plan_id: UUID
    effect_id: UUID
    mapping_id: UUID
    source_id: UUID
    catalog_version_id: UUID
    credential_version_id: UUID
    result_id: UUID
    sql_sha256: str
    row_limit: int
    created_at: datetime
    expires_at: datetime

    def associated_data(self) -> bytes:
        identifiers = (
            self.organization_id,
            self.creator_membership_id,
            self.job_id,
            self.lease_token,
            self.plan_id,
            self.effect_id,
            self.mapping_id,
            self.source_id,
            self.catalog_version_id,
            self.credential_version_id,
            self.result_id,
        )
        if (
            any(type(identifier) is not UUID for identifier in identifiers)
            or type(self.row_limit) is not int
            or not 1 <= self.row_limit <= 1000
            or type(self.sql_sha256) is not str
            or _DIGEST.fullmatch(self.sql_sha256) is None
            or type(self.created_at) is not datetime
            or type(self.expires_at) is not datetime
            or self.created_at.utcoffset() is None
            or self.expires_at.utcoffset() is None
        ):
            raise SourceResultProtectionError()
        try:
            start, end = self.created_at.astimezone(UTC), self.expires_at.astimezone(UTC)
            if not timedelta(0) < end - start <= timedelta(hours=1):
                raise SourceResultProtectionError()
            return (
                b"QueryPilot/source-query-result/v1\x00"
                + b"".join(identifier.bytes for identifier in identifiers)
                + self.sql_sha256.encode("ascii")
                + self.row_limit.to_bytes(2, "big")
                + start.isoformat(timespec="microseconds").encode("ascii")
                + b"\x00"
                + end.isoformat(timespec="microseconds").encode("ascii")
            )
        except (ValueError, OverflowError):
            raise SourceResultProtectionError() from None


@dataclass(frozen=True)
class SourceResultEnvelope:
    bundle_id: UUID
    plaintext_bytes: int
    chunks: tuple[CredentialEnvelope, ...] = field(repr=False)
    version: Literal[1] = 1

    def validate(self) -> None:
        if (
            type(self.version) is not int
            or self.version != 1
            or type(self.bundle_id) is not UUID
            or type(self.plaintext_bytes) is not int
            or not 1 <= self.plaintext_bytes <= MAX_RESULT_BYTES
            or type(self.chunks) is not tuple
            or not 1 <= len(self.chunks) <= _MAX_CHUNKS
            or len(self.chunks) != math.ceil(self.plaintext_bytes / _CHUNK_BYTES)
        ):
            raise SourceResultProtectionError()
        for index, chunk in enumerate(self.chunks):
            size = min(_CHUNK_BYTES, self.plaintext_bytes - index * _CHUNK_BYTES)
            if (
                type(chunk) is not CredentialEnvelope
                or type(chunk.ciphertext) is not bytes
                or len(chunk.ciphertext) != size + 16
            ):
                raise SourceResultProtectionError()


@dataclass(frozen=True)
class _ChunkContext:
    parent: bytes = field(repr=False)
    bundle_id: UUID
    count: int
    plaintext_bytes: int
    index: int

    def associated_data(self) -> bytes:
        return (
            self.parent
            + self.bundle_id.bytes
            + self.count.to_bytes(1, "big")
            + self.plaintext_bytes.to_bytes(4, "big")
            + self.index.to_bytes(1, "big")
        )


def _result(raw: bytes, context: SourceResultContext) -> SourceQueryResult:
    if not 1 <= len(raw) <= MAX_RESULT_BYTES:
        raise SourceResultProtectionError()
    value = SourceQueryResult.model_validate_json(raw, strict=True)
    estimate, policy = value.estimate.estimate, value.estimate.policy
    if (
        value.sql_sha256 != context.sql_sha256
        or not 1 <= len(value.columns) <= 32
        or len(set(value.columns)) != len(value.columns)
        or any(_IDENTIFIER.fullmatch(name) is None for name in value.columns)
        or len(value.rows) > context.row_limit
        or any(tuple(cell.name for cell in row) != value.columns for row in value.rows)
        or value.estimate.disposition != EstimateDisposition.WITHIN_ESTIMATE
        or value.estimate.reasons != ()
        or _DIGEST.fullmatch(value.estimate.explain_sha256) is None
        or not estimate.total_cost.is_finite()
        or not 0 <= estimate.total_cost <= policy.soft_total_cost
        or not 0 <= estimate.max_node_rows <= policy.soft_node_rows
        or not 0 <= estimate.max_row_volume_bytes <= policy.soft_row_volume_bytes
        or not 1 <= estimate.node_count <= 256
        or not 1 <= estimate.depth <= 32
        or value.model_dump_json().encode("utf-8") != raw
    ):
        raise SourceResultProtectionError()
    return value


class SourceResultEncryptor:
    """Bounded purpose-bound chunks, without widening credential envelope limits."""

    def __init__(self, encryptor: CredentialEncryptor) -> None:
        self._encryptor = encryptor

    async def encrypt(
        self, result: SourceQueryResult, context: SourceResultContext
    ) -> SourceResultEnvelope:
        try:
            parent = context.associated_data()
            raw = result.model_dump_json().encode("utf-8")
            _result(raw, context)
            bundle_id = uuid4()
            count = math.ceil(len(raw) / _CHUNK_BYTES)
            chunks = []
            for index in range(count):
                chunks.append(
                    await self._encryptor.encrypt(
                        SecretBytes(raw[index * _CHUNK_BYTES : (index + 1) * _CHUNK_BYTES]),
                        _ChunkContext(parent, bundle_id, count, len(raw), index),
                    )
                )
            envelope = SourceResultEnvelope(bundle_id, len(raw), tuple(chunks))
            envelope.validate()
            return envelope
        except (CredentialProtectionError, ValueError, OverflowError):
            raise SourceResultProtectionError() from None


class SourceResultDecryptor:
    def __init__(self, decryptor: CredentialDecryptor) -> None:
        self._decryptor = decryptor

    async def decrypt(
        self, envelope: SourceResultEnvelope, context: SourceResultContext
    ) -> SourceQueryResult:
        try:
            parent = context.associated_data()
            envelope.validate()
            parts = []
            for index, chunk in enumerate(envelope.chunks):
                plaintext = await self._decryptor.decrypt(
                    chunk,
                    _ChunkContext(
                        parent,
                        envelope.bundle_id,
                        len(envelope.chunks),
                        envelope.plaintext_bytes,
                        index,
                    ),
                )
                parts.append(plaintext.get_secret_value())
            raw = b"".join(parts)
            if len(raw) != envelope.plaintext_bytes:
                raise SourceResultProtectionError()
            return _result(raw, context)
        except (CredentialProtectionError, ValueError, OverflowError):
            raise SourceResultProtectionError() from None
