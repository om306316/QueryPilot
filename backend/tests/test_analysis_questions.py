import asyncio
import secrets
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import SecretBytes, ValidationError

from backend.app.connectors.credentials import (
    CredentialContext,
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialProtectionError,
    DevelopmentKeyManager,
)
from backend.app.security.analysis_questions import (
    QuestionContext,
    QuestionDecryptor,
    QuestionEncryptor,
    QuestionPayload,
    QuestionProtectionError,
)


def protection():
    keys = DevelopmentKeyManager(
        {"synthetic-question-key": SecretBytes(secrets.token_bytes(32))},
        "synthetic-question-key",
        environment="test",
    )
    return CredentialEncryptor(keys), CredentialDecryptor(keys)


def context() -> QuestionContext:
    return QuestionContext(
        uuid4(), uuid4(), uuid4(), datetime(2026, 4, 1, 0, 0, 0, 123456, tzinfo=UTC)
    )


def test_question_encryption_reuses_envelope_capabilities_without_leaking_plaintext() -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        payload = QuestionPayload(question="Synthetic private question must-not-echo.")
        binding = context()
        envelope = await QuestionEncryptor(encryptor).encrypt(payload, binding)
        assert b"must-not-echo" not in envelope.ciphertext
        assert "must-not-echo" not in repr(payload)
        restored = await QuestionDecryptor(decryptor).decrypt(envelope, binding)
        assert restored == payload
        same_instant = replace(
            binding,
            created_at=binding.created_at.astimezone(timezone(timedelta(hours=5, minutes=30))),
        )
        assert await QuestionDecryptor(decryptor).decrypt(envelope, same_instant) == payload

    asyncio.run(run())


@pytest.mark.parametrize("changed", ["organization", "owner", "question", "timestamp"])
def test_question_owner_tenant_identity_and_creation_clock_are_cryptographically_bound(
    changed: str,
) -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        altered = {
            "organization": replace(binding, organization_id=uuid4()),
            "owner": replace(binding, creator_membership_id=uuid4()),
            "question": replace(binding, question_id=uuid4()),
            "timestamp": replace(
                binding, created_at=binding.created_at + timedelta(microseconds=1)
            ),
        }[changed]
        envelope = await QuestionEncryptor(encryptor).encrypt(
            QuestionPayload(question="Synthetic private question."), binding
        )
        with pytest.raises(QuestionProtectionError):
            await QuestionDecryptor(decryptor).decrypt(envelope, altered)

    asyncio.run(run())


def test_source_and_question_envelopes_cannot_be_substituted_even_with_matching_ids_and_keys() -> (
    None
):
    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        source = CredentialContext(
            binding.organization_id, binding.creator_membership_id, binding.question_id
        )
        payload = QuestionPayload(question="Synthetic private question.")
        source_envelope = await encryptor.encrypt(payload.plaintext(), source)
        with pytest.raises(QuestionProtectionError):
            await QuestionDecryptor(decryptor).decrypt(source_envelope, binding)
        question_envelope = await QuestionEncryptor(encryptor).encrypt(payload, binding)
        with pytest.raises(CredentialProtectionError):
            await decryptor.decrypt(question_envelope, source)

    asyncio.run(run())


@pytest.mark.parametrize(
    "question",
    [" \n\t", "\ud800", "must-not-echo\x00", "must-not-echo\x1b", "x" * 8193],
)
def test_invalid_question_text_fails_without_echoing_input(question: str) -> None:
    with pytest.raises(ValidationError) as error:
        QuestionPayload(question=question)
    assert "must-not-echo" not in str(error.value)


def test_question_byte_ceiling_applies_to_the_complete_canonical_encrypted_payload() -> None:
    overhead = len(QuestionPayload(question="x").plaintext().get_secret_value()) - 1
    two_byte_count = 16384 - overhead - 8192
    maximum = "\u00e9" * two_byte_count + "x" * (8192 - two_byte_count)
    payload = QuestionPayload(question=maximum)
    assert len(payload.plaintext().get_secret_value()) == 16384
    with pytest.raises(ValidationError):
        QuestionPayload(question=maximum[:-1] + "\u00e9")

    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        envelope = await QuestionEncryptor(encryptor).encrypt(payload, binding)
        assert len(envelope.ciphertext) == 16400
        assert await QuestionDecryptor(decryptor).decrypt(envelope, binding) == payload

    asyncio.run(run())


@pytest.mark.parametrize(
    "raw",
    [
        b'{"version":"question-v1","question":"one","question":"two"}',
        b'{"version":"question-v1", "question":"two"}',
        b'{"version":"question-v1","question":"two","extra":"must-not-echo"}',
        b'{"version":"question-v2","question":"two"}',
    ],
)
def test_authenticated_noncanonical_or_unknown_question_documents_still_reject(raw: bytes) -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        envelope = await encryptor.encrypt(SecretBytes(raw), binding)
        with pytest.raises(QuestionProtectionError) as error:
            await QuestionDecryptor(decryptor).decrypt(envelope, binding)
        assert "must-not-echo" not in str(error.value)

    asyncio.run(run())


def test_naive_creation_metadata_is_not_silently_assumed_to_be_utc() -> None:
    async def run() -> None:
        encryptor, _ = protection()
        with pytest.raises(QuestionProtectionError):
            await QuestionEncryptor(encryptor).encrypt(
                QuestionPayload(question="Synthetic private question."),
                replace(context(), created_at=datetime(2026, 4, 1)),
            )

    asyncio.run(run())
