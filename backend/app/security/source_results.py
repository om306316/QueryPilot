import re
from dataclasses import dataclass
from typing import Literal

from pydantic import SecretBytes

from ai_engine.sql.explain import EstimateDisposition
from backend.app.connectors.credentials import (
    BoundedEnvelopeDecryptor,
    BoundedEnvelopeEncryptor,
    CredentialEnvelope,
    CredentialProtectionError,
    DataKeyUnwrapper,
    DataKeyWrapper,
)
from backend.app.connectors.postgres_query_reader import MAX_RESULT_BYTES, SourceQueryResult
from backend.app.security.source_probe_observations import (
    SourceProbeEstimatePayload,
    SourceProbeObservationContext,
    SourceProbeObservationProtectionError,
)

_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
_COLUMN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}", re.ASCII)


class SourceResultProtectionError(Exception):
    def __init__(self) -> None:
        super().__init__("Source result protection failed.")


@dataclass(frozen=True)
class SourceResultContext:
    execution: SourceProbeObservationContext
    row_limit: int
    explain_sha256: str
    mode: Literal["within_estimate", "explicit_review"]

    def associated_data(self) -> bytes:
        if (
            type(self.row_limit) is not int
            or not 1 <= self.row_limit <= 1000
            or type(self.explain_sha256) is not str
            or _DIGEST.fullmatch(self.explain_sha256) is None
            or self.mode not in ("within_estimate", "explicit_review")
        ):
            raise SourceResultProtectionError()
        return (
            b"QueryPilot/source-query-result/v1\x00"
            + self.execution.associated_data()
            + self.row_limit.to_bytes(2, "big")
            + self.mode.encode("ascii")
            + b"\x00"
            + self.explain_sha256.encode("ascii")
        )


def _plaintext(result: SourceQueryResult, context: SourceResultContext) -> SecretBytes:
    context.associated_data()
    if (
        result.sql_sha256 != context.execution.sql_sha256
        or result.estimate.explain_sha256 != context.explain_sha256
        or result.estimate.disposition == EstimateDisposition.REJECTED
        or (
            result.estimate.disposition == EstimateDisposition.REVIEW
            and context.mode != "explicit_review"
        )
        or not 1 <= len(result.columns) <= 32
        or len(set(result.columns)) != len(result.columns)
        or any(_COLUMN.fullmatch(column) is None for column in result.columns)
        or len(result.rows) > context.row_limit
        or any(
            len(row) != len(result.columns)
            or any(cell.name != column for cell, column in zip(row, result.columns, strict=True))
            for row in result.rows
        )
    ):
        raise SourceResultProtectionError()
    raw = result.model_dump_json().encode("utf-8")
    if len(raw) > MAX_RESULT_BYTES:
        raise SourceResultProtectionError()
    canonical = SourceQueryResult.model_validate_json(raw, strict=True)
    SourceProbeEstimatePayload(sql_sha256=canonical.sql_sha256, assessment=canonical.estimate)
    return SecretBytes(canonical.model_dump_json().encode("utf-8"))


class SourceResultEncryptor:
    """Bounded typed encoding only; caller still owes durable driver and access gates."""

    def __init__(self, wrapper: DataKeyWrapper) -> None:
        self._encryptor = BoundedEnvelopeEncryptor(wrapper, max_payload_bytes=MAX_RESULT_BYTES)

    async def encrypt(
        self, result: SourceQueryResult, context: SourceResultContext
    ) -> CredentialEnvelope:
        try:
            return await self._encryptor.encrypt(_plaintext(result, context), context)
        except (
            CredentialProtectionError,
            SourceProbeObservationProtectionError,
            ValueError,
            OverflowError,
        ):
            raise SourceResultProtectionError() from None


class SourceResultDecryptor:
    def __init__(self, unwrapper: DataKeyUnwrapper) -> None:
        self._decryptor = BoundedEnvelopeDecryptor(unwrapper, max_payload_bytes=MAX_RESULT_BYTES)

    async def decrypt(
        self, envelope: CredentialEnvelope, context: SourceResultContext
    ) -> SourceQueryResult:
        try:
            plaintext = await self._decryptor.decrypt(envelope, context)
            result = SourceQueryResult.model_validate_json(
                plaintext.get_secret_value(), strict=True
            )
            if _plaintext(result, context) != plaintext:
                raise SourceResultProtectionError()
            return result
        except (
            CredentialProtectionError,
            SourceProbeObservationProtectionError,
            ValueError,
            OverflowError,
        ):
            raise SourceResultProtectionError() from None
