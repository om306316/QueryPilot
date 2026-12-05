import asyncio
import secrets
from dataclasses import replace
from datetime import timedelta, timezone

import pytest
from pydantic import SecretBytes

from ai_engine.sql.admission import Binding
from ai_engine.sql.explain import EstimateDisposition, EstimateReason
from backend.app.connectors.credentials import (
    BoundedEnvelopeDecryptor,
    BoundedEnvelopeEncryptor,
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialProtectionError,
    DevelopmentKeyManager,
)
from backend.app.connectors.postgres_query_reader import MAX_RESULT_BYTES, SourceQueryResult
from backend.app.security.source_results import (
    SourceResultContext,
    SourceResultDecryptor,
    SourceResultEncryptor,
    SourceResultProtectionError,
)
from backend.app.services.metric_plan_payloads import PlanBinding
from backend.tests.test_source_probe_observations import example


def selection(disposition=EstimateDisposition.WITHIN_ESTIMATE):
    payload, execution = example(disposition)
    result = SourceQueryResult(
        sql_sha256=payload.sql_sha256,
        estimate=payload.assessment,
        columns=("value",),
        rows=((PlanBinding.from_binding(Binding("value", "synthetic-only-result")),),),
    )
    context = SourceResultContext(
        execution,
        100,
        payload.assessment.explain_sha256,
        "explicit_review" if disposition == EstimateDisposition.REVIEW else "within_estimate",
    )
    keys = DevelopmentKeyManager(
        {"synthetic": SecretBytes(secrets.token_bytes(32))}, "synthetic", environment="test"
    )
    return result, context, keys


@pytest.mark.parametrize(
    "disposition", [EstimateDisposition.WITHIN_ESTIMATE, EstimateDisposition.REVIEW]
)
def test_result_encryption_preserves_typed_values_and_hides_rows(disposition):
    async def run():
        result, context, keys = selection(disposition)
        envelope = await SourceResultEncryptor(keys).encrypt(result, context)
        restored = await SourceResultDecryptor(keys).decrypt(envelope, context)
        assert restored == result
        assert restored.rows[0][0].binding().value == "synthetic-only-result"
        assert restored.status == "requires_protected_result_persistence"
        assert "synthetic-only-result" not in repr(restored) + repr(envelope)
        offset = timezone(timedelta(hours=5, minutes=30))
        equivalent = replace(
            context,
            execution=replace(
                context.execution,
                created_at=context.execution.created_at.astimezone(offset),
                expires_at=context.execution.expires_at.astimezone(offset),
            ),
        )
        assert await SourceResultDecryptor(keys).decrypt(envelope, equivalent) == result

    asyncio.run(run())


@pytest.mark.parametrize("overshoot", [0, 1])
def test_result_codec_accepts_exact_128k_cap_and_rejects_one_extra_byte(overshoot):
    async def run():
        result, context, keys = selection()
        rows = [("A" * 4096,)] * 31 + [("",)]
        prototype = result.model_copy(
            update={
                "rows": tuple((PlanBinding.from_binding(Binding("value", row[0])),) for row in rows)
            }
        )
        padding = MAX_RESULT_BYTES - len(prototype.model_dump_json().encode("utf-8"))
        assert 0 < padding < 4096
        rows[-1] = ("A" * (padding + overshoot),)
        padded = result.model_copy(
            update={
                "rows": tuple((PlanBinding.from_binding(Binding("value", row[0])),) for row in rows)
            }
        )
        assert len(padded.model_dump_json().encode("utf-8")) == MAX_RESULT_BYTES + overshoot
        if overshoot:
            with pytest.raises(SourceResultProtectionError):
                await SourceResultEncryptor(keys).encrypt(padded, context)
        else:
            envelope = await SourceResultEncryptor(keys).encrypt(padded, context)
            assert len(envelope.ciphertext) == MAX_RESULT_BYTES + 16
            assert await SourceResultDecryptor(keys).decrypt(envelope, context) == padded
            with pytest.raises(CredentialProtectionError):
                await CredentialDecryptor(keys).decrypt(envelope, context)
        with pytest.raises(CredentialProtectionError):
            await CredentialEncryptor(keys).encrypt(SecretBytes(b"A" * 16385), context)

    asyncio.run(run())


@pytest.mark.parametrize("change", ["rows", "mode", "explain", "source"])
def test_result_ciphertext_binds_budget_mode_fresh_estimate_and_execution(change):
    async def run():
        result, context, keys = selection()
        envelope = await SourceResultEncryptor(keys).encrypt(result, context)
        changed = (
            replace(context, row_limit=99)
            if change == "rows"
            else replace(context, mode="explicit_review")
            if change == "mode"
            else replace(context, explain_sha256="b" * 64)
            if change == "explain"
            else replace(
                context,
                execution=replace(context.execution, source_id=context.execution.organization_id),
            )
        )
        with pytest.raises(SourceResultProtectionError):
            await SourceResultDecryptor(keys).decrypt(envelope, changed)
        with pytest.raises(CredentialProtectionError):
            await CredentialDecryptor(keys).decrypt(envelope, context.execution)

    asyncio.run(run())


@pytest.mark.parametrize(
    "change", ["sql", "explain", "columns", "cell", "rows", "width", "classification"]
)
def test_invalid_typed_result_cannot_be_encrypted_as_success(change):
    async def run():
        result, context, keys = selection()
        forged = (
            result.model_copy(update={"sql_sha256": "b" * 64})
            if change == "sql"
            else result.model_copy(
                update={"estimate": replace(result.estimate, explain_sha256="b" * 64)}
            )
            if change == "explain"
            else result.model_copy(update={"columns": ("value", "value")})
            if change == "columns"
            else result.model_copy(
                update={"rows": ((PlanBinding.from_binding(Binding("other", 1)),),)}
            )
            if change == "cell"
            else result.model_copy(update={"rows": result.rows * 101})
            if change == "rows"
            else result.model_copy(update={"rows": ((),)})
            if change == "width"
            else result.model_copy(
                update={"estimate": replace(result.estimate, reasons=(EstimateReason.COST_HARD,))}
            )
        )
        with pytest.raises(SourceResultProtectionError):
            await SourceResultEncryptor(keys).encrypt(forged, context)

    asyncio.run(run())


def test_hard_rejection_and_unapproved_review_are_not_result_payloads():
    async def run():
        for disposition in (EstimateDisposition.REJECTED, EstimateDisposition.REVIEW):
            result, context, keys = selection(disposition)
            with pytest.raises(SourceResultProtectionError):
                await SourceResultEncryptor(keys).encrypt(
                    result, replace(context, mode="within_estimate")
                )

    asyncio.run(run())


def test_noncanonical_authenticated_result_bytes_and_ciphertext_tampering_reject():
    async def run():
        result, context, keys = selection()
        envelope = await BoundedEnvelopeEncryptor(keys, max_payload_bytes=MAX_RESULT_BYTES).encrypt(
            SecretBytes(result.model_dump_json(indent=2).encode("utf-8")), context
        )
        with pytest.raises(SourceResultProtectionError):
            await SourceResultDecryptor(keys).decrypt(envelope, context)
        envelope = await SourceResultEncryptor(keys).encrypt(result, context)
        modified = replace(
            envelope, ciphertext=envelope.ciphertext[:-1] + bytes([envelope.ciphertext[-1] ^ 1])
        )
        with pytest.raises(SourceResultProtectionError):
            await SourceResultDecryptor(keys).decrypt(modified, context)

    asyncio.run(run())


@pytest.mark.parametrize("limit", [0, 131073, True])
def test_generic_envelope_budget_cannot_exceed_result_ceiling(limit):
    _, _, keys = selection()
    with pytest.raises(CredentialProtectionError):
        BoundedEnvelopeEncryptor(keys, max_payload_bytes=limit)
    with pytest.raises(CredentialProtectionError):
        BoundedEnvelopeDecryptor(keys, max_payload_bytes=limit)
