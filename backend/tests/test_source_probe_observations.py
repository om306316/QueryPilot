import asyncio
import secrets
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from uuid import uuid4

import pytest
from asyncpg.pgproto.pgproto import UUID as PostgresUUID
from pydantic import SecretBytes, ValidationError

from ai_engine.sql.explain import (
    EstimateDisposition,
    EstimatePolicy,
    assess_postgres_explain,
)
from backend.app.connectors.credentials import (
    CredentialDecryptor,
    CredentialEncryptor,
    DevelopmentKeyManager,
)
from backend.app.security.source_probe_observations import (
    SourceProbeEstimateDecryptor,
    SourceProbeEstimateEncryptor,
    SourceProbeEstimatePayload,
    SourceProbeObservationContext,
    SourceProbeObservationProtectionError,
)


def example(disposition=EstimateDisposition.WITHIN_ESTIMATE):
    policy = EstimatePolicy(
        soft_total_cost=Decimal("2")
        if disposition == EstimateDisposition.WITHIN_ESTIMATE
        else Decimal("0.5"),
        hard_total_cost=Decimal("0.75")
        if disposition == EstimateDisposition.REJECTED
        else Decimal("3"),
    )
    assessed = assess_postgres_explain(
        b'[{"Plan":{"Node Type":"Seq Scan","Total Cost":1.0,"Plan Rows":32,"Plan Width":8}}]',
        policy=policy,
    )
    payload = SourceProbeEstimatePayload(sql_sha256="a" * 64, assessment=assessed)
    now = datetime(2026, 12, 5, tzinfo=UTC)
    context = SourceProbeObservationContext(
        *(uuid4() for _ in range(11)), 0, payload.sql_sha256, now, now + timedelta(hours=1)
    )
    return payload, context


def codecs():
    keys = DevelopmentKeyManager(
        {"synthetic": SecretBytes(secrets.token_bytes(32))}, "synthetic", environment="test"
    )
    encryptor, decryptor = CredentialEncryptor(keys), CredentialDecryptor(keys)
    return (
        SourceProbeEstimateEncryptor(encryptor),
        SourceProbeEstimateDecryptor(decryptor),
        encryptor,
    )


def test_native_postgres_uuids_preserve_authenticated_context_and_cross_codec_readback():
    async def run():
        payload, context = example()
        native = replace(
            context,
            **{
                name: PostgresUUID(str(getattr(context, name)))
                for name in (
                    "organization_id",
                    "creator_membership_id",
                    "job_id",
                    "lease_token",
                    "plan_id",
                    "probe_id",
                    "mapping_id",
                    "source_id",
                    "catalog_version_id",
                    "credential_version_id",
                    "observation_id",
                )
            },
        )
        assert native.associated_data() == context.associated_data()
        encryptor, decryptor, _ = codecs()
        assert await decryptor.decrypt(await encryptor.encrypt(payload, native), context) == payload
        assert await decryptor.decrypt(await encryptor.encrypt(payload, context), native) == payload

    asyncio.run(run())


@pytest.mark.parametrize("disposition", list(EstimateDisposition))
def test_protected_probe_estimate_preserves_exact_cost_decision_and_context(disposition):
    async def run():
        payload, context = example(disposition)
        encryptor, decryptor, _ = codecs()
        envelope = await encryptor.encrypt(payload, context)
        result = await decryptor.decrypt(envelope, context)
        assert result == payload and result.assessment.disposition == disposition
        assert result.assessment.reasons == payload.assessment.reasons
        assert result.status == "requires_current_probe_observation_persistence"
        assert result.assessment.explain_sha256 not in repr(envelope)
        offset = timezone(timedelta(hours=5, minutes=30))
        equivalent = replace(
            context,
            created_at=context.created_at.astimezone(offset),
            expires_at=context.expires_at.astimezone(offset),
        )
        assert await decryptor.decrypt(envelope, equivalent) == payload

    asyncio.run(run())


@pytest.mark.parametrize(
    "field",
    [
        "organization_id",
        "creator_membership_id",
        "job_id",
        "lease_token",
        "plan_id",
        "probe_id",
        "mapping_id",
        "source_id",
        "catalog_version_id",
        "credential_version_id",
        "observation_id",
        "statement_index",
        "sql_sha256",
        "created_at",
        "expires_at",
    ],
)
def test_estimate_ciphertext_cannot_move_between_statements_contexts_or_clocks(field):
    async def run():
        payload, context = example()
        encryptor, decryptor, _ = codecs()
        envelope = await encryptor.encrypt(payload, context)
        changed = (
            1
            if field == "statement_index"
            else "b" * 64
            if field == "sql_sha256"
            else getattr(context, field) + timedelta(seconds=1)
            if field in {"created_at", "expires_at"}
            else uuid4()
        )
        # Keep the changed expiry inside the independent retention ceiling.
        if field == "expires_at":
            changed = context.expires_at - timedelta(seconds=1)
        with pytest.raises(SourceProbeObservationProtectionError):
            await decryptor.decrypt(envelope, replace(context, **{field: changed}))

    asyncio.run(run())


@pytest.mark.parametrize("change", ["downgrade", "missing_reason", "duplicate_reason", "digest"])
def test_estimate_payload_cannot_downgrade_or_fabricate_the_classification(change):
    payload, context = example(EstimateDisposition.REJECTED)
    assessment = (
        replace(payload.assessment, disposition=EstimateDisposition.WITHIN_ESTIMATE)
        if change == "downgrade"
        else replace(payload.assessment, reasons=())
        if change == "missing_reason"
        else replace(payload.assessment, reasons=payload.assessment.reasons * 2)
        if change == "duplicate_reason"
        else replace(payload.assessment, explain_sha256="invalid")
    )
    forged = payload.model_copy(update={"assessment": assessment})
    encryptor, _, _ = codecs()
    with pytest.raises(SourceProbeObservationProtectionError):
        asyncio.run(encryptor.encrypt(forged, context))


@pytest.mark.parametrize(
    "field,value",
    [
        ("total_cost", Decimal("-1")),
        ("total_cost", Decimal("NaN")),
        ("max_node_rows", -1),
        ("max_row_volume_bytes", (2**63 - 1) * (2**31 - 1) + 1),
        ("node_count", 0),
        ("node_count", 257),
        ("depth", 0),
        ("depth", 2),
    ],
)
def test_malformed_extracted_estimates_are_not_treated_as_safe(field, value):
    payload, _ = example()
    malformed = replace(
        payload.assessment, estimate=replace(payload.assessment.estimate, **{field: value})
    )
    with pytest.raises(ValidationError):
        SourceProbeEstimatePayload(sql_sha256=payload.sql_sha256, assessment=malformed)


@pytest.mark.parametrize("change", ["naive", "empty", "overlong", "index", "sql"])
def test_invalid_observation_context_rejects_before_wrapping(change):
    payload, context = example()
    context = (
        replace(context, created_at=context.created_at.replace(tzinfo=None))
        if change == "naive"
        else replace(context, expires_at=context.created_at)
        if change == "empty"
        else replace(context, expires_at=context.expires_at + timedelta(microseconds=1))
        if change == "overlong"
        else replace(context, statement_index=True)
        if change == "index"
        else replace(context, sql_sha256="invalid")
    )
    encryptor, _, _ = codecs()
    with pytest.raises(SourceProbeObservationProtectionError):
        asyncio.run(encryptor.encrypt(payload, context))


def test_noncanonical_authenticated_estimate_payload_is_rejected_after_unwrap():
    async def run():
        payload, context = example()
        _, decryptor, generic = codecs()
        envelope = await generic.encrypt(
            SecretBytes(payload.plaintext().get_secret_value() + b"\n"), context
        )
        with pytest.raises(
            SourceProbeObservationProtectionError,
            match=r"^Source probe observation protection failed\.$",
        ):
            await decryptor.decrypt(envelope, context)

    asyncio.run(run())


def test_exact_context_sql_pin_rejects_before_encryption():
    payload, context = example()
    encryptor, _, _ = codecs()
    with pytest.raises(SourceProbeObservationProtectionError):
        asyncio.run(encryptor.encrypt(payload, replace(context, sql_sha256="b" * 64)))
