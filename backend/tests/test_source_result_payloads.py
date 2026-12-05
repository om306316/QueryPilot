import asyncio
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta, timezone
from decimal import Decimal
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from pydantic import SecretBytes

from ai_engine.sql.explain import EstimateDisposition
from backend.app.connectors.credentials import (
    CredentialContext,
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialProtectionError,
    DevelopmentKeyManager,
)
from backend.app.connectors.postgres_query_reader import (
    MAX_RESULT_BYTES,
    SourceQueryResult,
    encode_result_row,
)
from backend.app.services.source_result_payloads import (
    SourceResultContext,
    SourceResultDecryptor,
    SourceResultEncryptor,
    SourceResultProtectionError,
)
from backend.tests.test_source_query_reader import estimate


def result(*, exact_cap=False, overshoot=0):
    rows = [("A" * 4096,)] * (31 if exact_cap else 6) + [("",)]
    value = SourceQueryResult(
        sql_sha256="a" * 64,
        estimate=estimate(),
        columns=("value",),
        rows=tuple(encode_result_row(row, ("value",))[0] for row in rows),
    )
    if exact_cap:
        padding = MAX_RESULT_BYTES - len(value.model_dump_json().encode())
        rows[-1] = ("A" * (padding + overshoot),)
        value = value.model_copy(
            update={"rows": tuple(encode_result_row(row, ("value",))[0] for row in rows)}
        )
    return value


def context():
    return SourceResultContext(
        *(uuid4() for _ in range(11)),
        "a" * 64,
        1000,
        datetime(2026, 1, 1, tzinfo=UTC),
        datetime(2026, 1, 1, 1, tzinfo=UTC),
    )


def cryptography():
    keys = DevelopmentKeyManager({"test": SecretBytes(b"x" * 32)}, "test", environment="test")
    return CredentialEncryptor(keys), CredentialDecryptor(keys)


def test_result_exact_full_cap_round_trip_uses_eight_bounded_purpose_bound_chunks():
    async def run():
        value, pins = result(exact_cap=True), context()
        wraps, reads = cryptography()
        envelope = await SourceResultEncryptor(wraps).encrypt(value, pins)
        assert envelope.plaintext_bytes == MAX_RESULT_BYTES
        assert len(envelope.chunks) == 8
        assert all(len(chunk.ciphertext) == 16400 for chunk in envelope.chunks)
        assert "A" * 32 not in repr(envelope)
        restored = await SourceResultDecryptor(reads).decrypt(envelope, pins)
        assert restored.model_dump_json() == value.model_dump_json()
        shifted = replace(
            pins,
            created_at=pins.created_at.astimezone(timezone(timedelta(hours=5))),
            expires_at=pins.expires_at.astimezone(timezone(timedelta(hours=5))),
        )
        assert await SourceResultDecryptor(reads).decrypt(envelope, shifted) == value
        with pytest.raises(CredentialProtectionError):
            await wraps.encrypt(
                SecretBytes(b"x" * 16385),
                CredentialContext(pins.organization_id, pins.source_id, pins.credential_version_id),
            )

    asyncio.run(run())


def test_one_byte_result_overshoot_rejects_before_any_key_wrap():
    async def run():
        wraps, _ = cryptography()
        spy = AsyncMock(wraps=wraps.encrypt)
        wraps.encrypt = spy
        with pytest.raises(SourceResultProtectionError):
            await SourceResultEncryptor(wraps).encrypt(
                result(exact_cap=True, overshoot=1), context()
            )
        assert spy.await_count == 0

    asyncio.run(run())


def test_result_codec_preserves_typed_scalar_values_and_utf8_bytes():
    async def run():
        values = (
            None,
            True,
            1,
            -0.0,
            Decimal("1.2300"),
            date(2026, 1, 1),
            datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=5, minutes=30))),
            '\u00e9\n"',
        )
        columns = tuple(f"value{index}" for index in range(len(values)))
        value = SourceQueryResult(
            sql_sha256="a" * 64,
            estimate=estimate(),
            columns=columns,
            rows=(encode_result_row(values, columns)[0],),
        )
        wraps, reads = cryptography()
        pins = context()
        envelope = await SourceResultEncryptor(wraps).encrypt(value, pins)
        restored = await SourceResultDecryptor(reads).decrypt(envelope, pins)
        assert restored.model_dump_json() == value.model_dump_json()
        assert [cell.binding().value for cell in restored.rows[0]] == list(values)

    asyncio.run(run())


@pytest.mark.parametrize(
    "field",
    [
        "organization_id",
        "creator_membership_id",
        "job_id",
        "lease_token",
        "plan_id",
        "effect_id",
        "mapping_id",
        "source_id",
        "catalog_version_id",
        "credential_version_id",
        "result_id",
        "sql_sha256",
        "row_limit",
        "created_at",
        "expires_at",
    ],
)
def test_result_chunks_bind_all_exact_owner_source_effect_and_clock_pins(field):
    async def run():
        pins, value = context(), result()
        wraps, reads = cryptography()
        envelope = await SourceResultEncryptor(wraps).encrypt(value, pins)
        if field == "sql_sha256":
            changed = "b" * 64
        elif field == "row_limit":
            changed = 999
        elif field == "created_at":
            changed = pins.created_at + timedelta(seconds=1)
        elif field == "expires_at":
            changed = pins.expires_at - timedelta(seconds=1)
        else:
            changed = uuid4()
        with pytest.raises(SourceResultProtectionError):
            await SourceResultDecryptor(reads).decrypt(envelope, replace(pins, **{field: changed}))

    asyncio.run(run())


@pytest.mark.parametrize(
    "change", ["reordered", "mixed", "removed", "duplicated", "tampered", "size"]
)
def test_chunk_replay_truncation_reordering_and_cross_bundle_splicing_fail_closed(change):
    async def run():
        pins, value = context(), result(exact_cap=True)
        wraps, reads = cryptography()
        envelope = await SourceResultEncryptor(wraps).encrypt(value, pins)
        if change == "reordered":
            altered = replace(envelope, chunks=tuple(reversed(envelope.chunks)))
        elif change == "mixed":
            other = await SourceResultEncryptor(wraps).encrypt(value, pins)
            altered = replace(envelope, chunks=(other.chunks[0],) + envelope.chunks[1:])
        elif change == "removed":
            altered = replace(envelope, chunks=envelope.chunks[:-1])
        elif change == "duplicated":
            altered = replace(envelope, chunks=envelope.chunks + (envelope.chunks[0],))
        elif change == "size":
            altered = replace(envelope, plaintext_bytes=envelope.plaintext_bytes - 1)
        else:
            chunk = envelope.chunks[0]
            altered = replace(
                envelope,
                chunks=(
                    replace(
                        chunk, ciphertext=bytes([chunk.ciphertext[0] ^ 1]) + chunk.ciphertext[1:]
                    ),
                )
                + envelope.chunks[1:],
            )
        with pytest.raises(SourceResultProtectionError):
            await SourceResultDecryptor(reads).decrypt(altered, pins)

    asyncio.run(run())


@pytest.mark.parametrize("change", ["width", "names", "rows", "digest", "review", "cost", "nodes"])
def test_result_protection_revalidates_copied_shape_row_and_estimate_bounds(change):
    async def run():
        value, pins = result(), context()
        if change == "width":
            value = value.model_copy(update={"columns": ("value", "extra")})
        elif change == "names":
            value = value.model_copy(update={"columns": ("other",)})
        elif change == "rows":
            pins = replace(pins, row_limit=1)
        elif change == "digest":
            value = value.model_copy(update={"sql_sha256": "b" * 64})
        else:
            assessed = value.estimate
            if change == "review":
                assessed = replace(assessed, disposition=EstimateDisposition.REVIEW)
            elif change == "cost":
                assessed = replace(
                    assessed, estimate=replace(assessed.estimate, total_cost=Decimal("10001"))
                )
            else:
                assessed = replace(assessed, estimate=replace(assessed.estimate, node_count=257))
            value = value.model_copy(update={"estimate": assessed})
        wraps, _ = cryptography()
        with pytest.raises(SourceResultProtectionError):
            await SourceResultEncryptor(wraps).encrypt(value, pins)

    asyncio.run(run())


def test_invalid_context_and_envelope_shapes_fail_before_key_unwrap():
    async def run():
        pins, value = context(), result()
        wraps, reads = cryptography()
        envelope = await SourceResultEncryptor(wraps).encrypt(value, pins)
        spy = AsyncMock(wraps=reads.decrypt)
        reads.decrypt = spy
        invalid_contexts = (
            replace(pins, row_limit=True),
            replace(pins, created_at=pins.created_at.replace(tzinfo=None)),
            replace(pins, expires_at=pins.expires_at + timedelta(microseconds=1)),
            replace(pins, expires_at=pins.created_at),
        )
        for invalid in invalid_contexts:
            with pytest.raises(SourceResultProtectionError):
                await SourceResultDecryptor(reads).decrypt(envelope, invalid)
        for invalid in (
            replace(envelope, version=True),
            replace(envelope, chunks=()),
            replace(envelope, plaintext_bytes=True),
        ):
            with pytest.raises(SourceResultProtectionError):
                await SourceResultDecryptor(reads).decrypt(invalid, pins)
        assert spy.await_count == 0

    asyncio.run(run())
