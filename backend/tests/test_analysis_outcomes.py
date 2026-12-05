import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import SecretBytes, ValidationError

from ai_engine.intake.contracts import (
    ClarificationField,
    IntakeOutcome,
    IntakeStatus,
    QuestionClass,
    UsageLedger,
)
from backend.app.security.analysis_outcomes import (
    IntakeOutcomePayload,
    OutcomeContext,
    OutcomeDecryptor,
    OutcomeEncryptor,
    OutcomeProtectionError,
)
from backend.app.security.analysis_questions import (
    QuestionContext,
    QuestionDecryptor,
    QuestionProtectionError,
)
from backend.tests.test_analysis_questions import protection


def payload(fields: tuple[ClarificationField, ...] = (ClarificationField.QUESTION,)):
    return IntakeOutcomePayload(
        outcome=IntakeOutcome(
            status=IntakeStatus.CLARIFICATION,
            question_class=QuestionClass.UNKNOWN,
            clarification=fields,
            calls=0,
            usage=UsageLedger(),
        )
    )


def context() -> OutcomeContext:
    return OutcomeContext(
        uuid4(),
        uuid4(),
        uuid4(),
        uuid4(),
        uuid4(),
        datetime(2026, 4, 1, 0, 0, 0, 123456, tzinfo=UTC),
    )


def test_outcome_roundtrip_masks_structured_content_and_lease() -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        binding, original = context(), payload()
        envelope = await OutcomeEncryptor(encryptor).encrypt(original, binding)
        assert "clarification" not in repr(original)
        assert str(binding.lease_token) not in repr(binding)
        assert b"clarification" not in envelope.ciphertext
        other_zone = replace(
            binding, created_at=binding.created_at.astimezone(timezone(timedelta(hours=5)))
        )
        assert await OutcomeDecryptor(decryptor).decrypt(envelope, other_zone) == original

    asyncio.run(run())


@pytest.mark.parametrize(
    "changed",
    [
        "organization_id",
        "creator_membership_id",
        "job_id",
        "lease_token",
        "outcome_id",
        "created_at",
    ],
)
def test_every_outcome_identity_component_is_authenticated(changed: str) -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        altered = replace(
            binding,
            **{
                changed: binding.created_at + timedelta(microseconds=1)
                if changed == "created_at"
                else uuid4()
            },
        )
        envelope = await OutcomeEncryptor(encryptor).encrypt(payload(), binding)
        with pytest.raises(OutcomeProtectionError):
            await OutcomeDecryptor(decryptor).decrypt(envelope, altered)

    asyncio.run(run())


def test_question_and_outcome_domains_cannot_substitute_envelopes() -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        question = QuestionContext(
            binding.organization_id,
            binding.creator_membership_id,
            binding.outcome_id,
            binding.created_at,
        )
        question_envelope = await encryptor.encrypt(payload().plaintext(), question)
        with pytest.raises(OutcomeProtectionError):
            await OutcomeDecryptor(decryptor).decrypt(question_envelope, binding)
        outcome_envelope = await OutcomeEncryptor(encryptor).encrypt(payload(), binding)
        with pytest.raises(QuestionProtectionError):
            await QuestionDecryptor(decryptor).decrypt(outcome_envelope, question)

    asyncio.run(run())


def test_complete_canonical_outcome_byte_ceiling_roundtrips_at_the_exact_limit() -> None:
    base = len(payload().plaintext().get_secret_value())
    count, remainder = divmod(16384 - base, 11)
    fields = [ClarificationField.QUESTION] * (count + 1)
    fields[:remainder] = [ClarificationField.DIMENSION] * remainder
    maximum = payload(tuple(fields))
    assert len(maximum.plaintext().get_secret_value()) == 16384
    with pytest.raises(ValidationError):
        payload(tuple(fields + [ClarificationField.QUESTION]))

    async def run() -> None:
        encryptor, decryptor = protection()
        binding = context()
        envelope = await OutcomeEncryptor(encryptor).encrypt(maximum, binding)
        assert len(envelope.ciphertext) == 16400
        assert await OutcomeDecryptor(decryptor).decrypt(envelope, binding) == maximum

    asyncio.run(run())


@pytest.mark.parametrize("change", ["whitespace", "duplicate", "extra", "version"])
def test_authenticated_noncanonical_and_unknown_outcomes_reject(change: str) -> None:
    async def run() -> None:
        encryptor, decryptor = protection()
        raw = payload().plaintext().get_secret_value()
        changed = {
            "whitespace": b" " + raw,
            "duplicate": raw.replace(
                b'"version":"intake-outcome-v1",',
                b'"version":"intake-outcome-v1","version":"intake-outcome-v1",',
            ),
            "extra": raw[:-1] + b',"extra":"must-not-echo"}',
            "version": raw.replace(b"intake-outcome-v1", b"must-not-echo"),
        }[change]
        binding = context()
        envelope = await encryptor.encrypt(SecretBytes(changed), binding)
        with pytest.raises(OutcomeProtectionError) as error:
            await OutcomeDecryptor(decryptor).decrypt(envelope, binding)
        assert "must-not-echo" not in str(error.value)

    asyncio.run(run())


def test_naive_outcome_clock_is_not_assumed_to_be_utc() -> None:
    async def run() -> None:
        encryptor, _ = protection()
        with pytest.raises(OutcomeProtectionError):
            await OutcomeEncryptor(encryptor).encrypt(
                payload(), replace(context(), created_at=datetime(2026, 4, 1))
            )

    asyncio.run(run())
