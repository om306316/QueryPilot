import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import SecretBytes, ValidationError

from backend.app.connectors.credentials import (
    CredentialContext,
    CredentialDecryptor,
    CredentialEncryptor,
    DevelopmentKeyManager,
)
from backend.app.connectors.postgres_catalog import RelationName
from backend.app.connectors.postgres_row_scope import SourceRowScope
from backend.app.security.source_row_mapping import (
    SourceMappingContext,
    SourceMappingDecryptor,
    SourceMappingEncryptor,
    SourceMappingPayload,
    SourceMappingProtectionError,
)


def example():
    context = SourceMappingContext(*(uuid4() for _ in range(6)), datetime(2026, 1, 1, tzinfo=UTC))
    selection = SourceRowScope(
        RelationName("commerce", "orders"), "reader", "tenant", "id", uuid4()
    )
    payload = SourceMappingPayload(
        source_id=context.source_id,
        catalog_version_id=context.catalog_version_id,
        credential_version_id=context.credential_version_id,
        selection=selection,
    )
    keys = DevelopmentKeyManager({"test": SecretBytes(b"x" * 32)}, "test", environment="test")
    return context, payload, CredentialEncryptor(keys), CredentialDecryptor(keys)


def test_mapping_round_trip_preserves_exact_scope_without_repr_disclosure():
    async def run():
        context, payload, wraps, reads = example()
        envelope = await SourceMappingEncryptor(wraps).encrypt(payload, context)
        assert await SourceMappingDecryptor(reads).decrypt(envelope, context) == payload
        assert str(payload.selection.tenant_value) not in repr(payload)
        assert str(payload.selection.tenant_value) not in repr(payload.selection)
        assert str(payload.selection.tenant_value).encode() not in envelope.ciphertext
        equivalent = replace(
            context, created_at=context.created_at.astimezone(timezone(timedelta(hours=5)))
        )
        assert await SourceMappingDecryptor(reads).decrypt(envelope, equivalent) == payload
        with pytest.raises(SourceMappingProtectionError):
            await SourceMappingDecryptor(reads).decrypt(
                replace(envelope, ciphertext=envelope.ciphertext[:-1] + b"!"), context
            )

    asyncio.run(run())


@pytest.mark.parametrize(
    "field",
    [
        "organization_id",
        "creator_membership_id",
        "mapping_id",
        "source_id",
        "catalog_version_id",
        "credential_version_id",
        "created_at",
    ],
)
def test_mapping_ciphertext_is_bound_to_all_storage_context_fields(field):
    async def run():
        context, payload, wraps, reads = example()
        envelope = await SourceMappingEncryptor(wraps).encrypt(payload, context)
        changed = context.created_at + timedelta(seconds=1) if field == "created_at" else uuid4()
        with pytest.raises(SourceMappingProtectionError):
            await SourceMappingDecryptor(reads).decrypt(
                envelope, replace(context, **{field: changed})
            )

    asyncio.run(run())


@pytest.mark.parametrize("field", ["source_id", "catalog_version_id", "credential_version_id"])
def test_mapping_encryptor_and_reader_reject_mismatched_payload_pins(field):
    async def run():
        context, payload, wraps, reads = example()
        altered = payload.model_copy(update={field: uuid4()})
        with pytest.raises(SourceMappingProtectionError):
            await SourceMappingEncryptor(wraps).encrypt(altered, context)
        envelope = await wraps.encrypt(altered.plaintext(), context)
        with pytest.raises(SourceMappingProtectionError):
            await SourceMappingDecryptor(reads).decrypt(envelope, context)

    asyncio.run(run())


@pytest.mark.parametrize(
    "change",
    [
        {"reader_role": "bad role"},
        {"tenant_column": "id;SELECT"},
        {"policy_name": ""},
        {"tenant_value": "not-a-uuid"},
    ],
)
def test_mapping_scope_rejects_invalid_or_untyped_operator_selection(change):
    _, payload, _, _ = example()
    with pytest.raises(ValidationError):
        SourceMappingPayload.model_validate(
            payload.model_dump() | {"selection": replace(payload.selection, **change)}
        )


def test_mapping_codec_rejects_noncanonical_naive_and_wrong_purpose_inputs():
    async def run():
        context, payload, wraps, reads = example()
        with pytest.raises(SourceMappingProtectionError):
            await SourceMappingEncryptor(wraps).encrypt(
                payload, replace(context, created_at=context.created_at.replace(tzinfo=None))
            )
        for content in (b"{}", b" " + payload.plaintext().get_secret_value()):
            envelope = await wraps.encrypt(SecretBytes(content), context)
            with pytest.raises(SourceMappingProtectionError):
                await SourceMappingDecryptor(reads).decrypt(envelope, context)
        envelope = await wraps.encrypt(
            payload.plaintext(),
            CredentialContext(
                context.organization_id, context.source_id, context.credential_version_id
            ),
        )
        with pytest.raises(SourceMappingProtectionError):
            await SourceMappingDecryptor(reads).decrypt(envelope, context)

    asyncio.run(run())
