import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import SecretBytes, SecretStr, ValidationError

from ai_engine.providers.settings import ModelProviderSettings, ProviderKind
from backend.app.security.analysis_questions import QuestionContext
from backend.app.security.model_credentials import (
    ModelCredentialContext,
    ModelCredentialPayload,
    ModelCredentialProtectionError,
    ModelKeyDecryptor,
    ModelKeyEncryptor,
)
from backend.app.security.model_policy import ProviderProfile
from backend.tests.test_analysis_questions import protection


def context():
    return ModelCredentialContext(
        uuid4(), uuid4(), uuid4(), datetime(2026, 4, 1, 0, 0, 0, 123456, tzinfo=UTC)
    )


def payload(binding, key="synthetic-must-not-echo"):
    settings = ModelProviderSettings(
        enabled=True, provider=ProviderKind.OPENAI, model="synthetic-model", api_key=SecretStr(key)
    )
    return ModelCredentialPayload(
        profile=ProviderProfile.from_settings(settings, binding.credential_id),
        api_key=settings.api_key,
        deadline_seconds=settings.deadline_seconds,
    )


def test_model_key_envelope_roundtrip_masks_secret_and_normalizes_equivalent_instants() -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        original = payload(binding)
        assert "synthetic-must-not-echo" not in repr(original)
        assert "synthetic-must-not-echo" not in original.model_dump_json()
        envelope = await ModelKeyEncryptor(encryptor).encrypt(original, binding)
        assert b"synthetic-must-not-echo" not in envelope.ciphertext
        other_zone = replace(
            binding, created_at=binding.created_at.astimezone(timezone(timedelta(hours=5)))
        )
        restored = await ModelKeyDecryptor(decryptor).decrypt(envelope, other_zone)
        assert restored.plaintext().get_secret_value() == original.plaintext().get_secret_value()

    asyncio.run(run())


@pytest.mark.parametrize(
    "changed",
    [
        "organization_id",
        "creator_membership_id",
        "credential_id",
        "created_at",
    ],
)
def test_model_key_context_substitution_rejects(changed) -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        envelope = await ModelKeyEncryptor(encryptor).encrypt(payload(binding), binding)
        altered = replace(
            binding,
            **{
                changed: binding.created_at + timedelta(microseconds=1)
                if changed == "created_at"
                else uuid4(),
            },
        )
        with pytest.raises(ModelCredentialProtectionError):
            await ModelKeyDecryptor(decryptor).decrypt(envelope, altered)

    asyncio.run(run())


def test_profile_and_envelope_credential_version_cannot_disagree() -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        original = payload(replace(binding, credential_id=uuid4()))
        with pytest.raises(ModelCredentialProtectionError):
            await ModelKeyEncryptor(encryptor).encrypt(original, binding)
        forged = await encryptor.encrypt(original.plaintext(), binding)
        with pytest.raises(ModelCredentialProtectionError):
            await ModelKeyDecryptor(decryptor).decrypt(forged, binding)

    asyncio.run(run())


def test_question_envelope_cannot_substitute_for_a_model_key() -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        question = QuestionContext(
            binding.organization_id,
            binding.creator_membership_id,
            binding.credential_id,
            binding.created_at,
        )
        envelope = await encryptor.encrypt(payload(binding).plaintext(), question)
        with pytest.raises(ModelCredentialProtectionError):
            await ModelKeyDecryptor(decryptor).decrypt(envelope, binding)

    asyncio.run(run())


@pytest.mark.parametrize(
    "key",
    [
        "",
        "must-not-echo ",
        "must-not-echo\n",
        "must-not-echo\x00",
        "x" * 4097,
    ],
)
def test_invalid_model_key_material_does_not_echo(key) -> None:
    with pytest.raises(ValidationError) as error:
        ModelCredentialPayload(
            profile=payload(context()).profile, api_key=SecretStr(key), deadline_seconds=30.0
        )
    assert "must-not-echo" not in str(error.value)


def test_maximum_escaped_key_material_roundtrips_without_truncation() -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        original = payload(binding, "\\" * 4096)
        assert len(original.plaintext().get_secret_value()) < 16384
        envelope = await ModelKeyEncryptor(encryptor).encrypt(original, binding)
        restored = await ModelKeyDecryptor(decryptor).decrypt(envelope, binding)
        assert restored.api_key.get_secret_value() == "\\" * 4096

    asyncio.run(run())


@pytest.mark.parametrize("change", ["whitespace", "duplicate", "extra", "version"])
def test_authenticated_noncanonical_model_keys_reject_without_echoing(change) -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        raw = payload(binding).plaintext().get_secret_value()
        changed = {
            "whitespace": b" " + raw,
            "duplicate": raw.replace(
                b'"version":"model-credential-v1",',
                b'"version":"model-credential-v1","version":"model-credential-v1",',
            ),
            "extra": raw[:-1] + b',"extra":"must-not-echo"}',
            "version": raw.replace(b"model-credential-v1", b"must-not-echo"),
        }[change]
        envelope = await encryptor.encrypt(SecretBytes(changed), binding)
        with pytest.raises(ModelCredentialProtectionError) as error:
            await ModelKeyDecryptor(decryptor).decrypt(envelope, binding)
        assert "must-not-echo" not in str(error.value)

    asyncio.run(run())
