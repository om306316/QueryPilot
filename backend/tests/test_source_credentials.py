import asyncio
import secrets
from dataclasses import replace
from uuid import uuid4

import pytest
from pydantic import SecretBytes, SecretStr

from backend.app.connectors.credentials import (
    CredentialContext,
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialEnvelope,
    CredentialProtectionError,
    DevelopmentKeyManager,
)
from backend.app.services.source_credentials import PostgresCredentials


def test_canonical_postgres_credentials_survive_protected_round_trip() -> None:
    async def run() -> None:
        credentials = PostgresCredentials(
            username=SecretStr("synthetic_reader"),
            password=SecretStr('synthetic \u00e9 password "with" escapes\n'),
        )
        keys, binding = manager(), context()
        envelope = await CredentialEncryptor(keys).encrypt(credentials.plaintext(), binding)
        restored = PostgresCredentials.from_plaintext(
            await CredentialDecryptor(keys).decrypt(envelope, binding)
        )
        assert restored == credentials
        assert restored.plaintext() == credentials.plaintext()
        assert credentials.password.get_secret_value() not in repr(restored)

    asyncio.run(run())


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"x" * 16_385,
        b"\xff",
        b"null",
        b"[]",
        b'{"username":"reader","password":12}',
        b'{"username":"reader","password":""}',
        b'{"username":"reader","password":"synthetic","extra":true}',
        b'{"username":"reader","username":"reader","password":"synthetic"}',
        b'{"password":"synthetic","username":"reader"}',
        b'{"username": "reader","password":"synthetic"}',
        b'{"username":"reader","password":"synthetic"}\n',
        b'{"username":"reader","password":"synthetic\\u0000"}',
        b'{"username":"reader","password":"synthetic\\ud800"}',
        b'{"username":"reader","password":"synthetic\\u00e9"}',
    ],
)
def test_noncanonical_or_invalid_postgres_credentials_fail_without_secret_details(
    payload: bytes,
) -> None:
    with pytest.raises(CredentialProtectionError, match=r"^Credential protection failed\.$"):
        PostgresCredentials.from_plaintext(SecretBytes(payload))


def manager() -> DevelopmentKeyManager:
    return DevelopmentKeyManager(
        {"synthetic": SecretBytes(secrets.token_bytes(32))}, "synthetic", environment="test"
    )


def context() -> CredentialContext:
    return CredentialContext(uuid4(), uuid4(), uuid4())


def test_randomized_envelope_round_trip_and_secret_representations() -> None:
    async def run() -> None:
        keys, binding = manager(), context()
        encryptor, decryptor = CredentialEncryptor(keys), CredentialDecryptor(keys)
        plaintext = SecretBytes(b"synthetic password with \x00 and unicode \xc3\xa9")
        first = await encryptor.encrypt(plaintext, binding)
        second = await encryptor.encrypt(plaintext, binding)
        assert first.nonce != second.nonce
        assert first.wrapped_key != second.wrapped_key
        assert first.ciphertext != second.ciphertext
        assert plaintext.get_secret_value() not in first.ciphertext
        assert plaintext.get_secret_value().decode("utf-8") not in repr(first)
        restored = await decryptor.decrypt(first, binding)
        assert restored == plaintext
        assert plaintext.get_secret_value().decode("utf-8") not in repr(restored)
        large = SecretBytes(b"x" * 16_384)
        assert await decryptor.decrypt(await encryptor.encrypt(large, binding), binding) == large

    asyncio.run(run())


@pytest.mark.parametrize("field", ["organization_id", "source_id", "credential_version_id"])
def test_ciphertext_cannot_move_between_owners_sources_or_versions(field: str) -> None:
    async def run() -> None:
        keys, binding = manager(), context()
        envelope = await CredentialEncryptor(keys).encrypt(SecretBytes(b"synthetic"), binding)
        with pytest.raises(CredentialProtectionError, match="^Credential protection failed\\.$"):
            await CredentialDecryptor(keys).decrypt(envelope, replace(binding, **{field: uuid4()}))

    asyncio.run(run())


@pytest.mark.parametrize("field", ["key_id", "wrapped_key", "nonce", "ciphertext", "version"])
def test_every_envelope_component_is_validated_or_authenticated(field: str) -> None:
    async def run() -> None:
        keys, binding = manager(), context()
        envelope = await CredentialEncryptor(keys).encrypt(SecretBytes(b"synthetic"), binding)
        original = getattr(envelope, field)
        value = (
            "unknown"
            if field == "key_id"
            else 2
            if field == "version"
            else bytes([original[0] ^ 1]) + original[1:]
        )
        with pytest.raises(CredentialProtectionError):
            await CredentialDecryptor(keys).decrypt(replace(envelope, **{field: value}), binding)

    asyncio.run(run())


def test_key_rotation_reads_old_keys_until_explicit_retirement() -> None:
    async def run() -> None:
        old, new = SecretBytes(secrets.token_bytes(32)), SecretBytes(secrets.token_bytes(32))
        binding, plaintext = context(), SecretBytes(b"synthetic rotation")
        before = DevelopmentKeyManager({"old": old}, "old", environment="test")
        after = DevelopmentKeyManager({"old": old, "new": new}, "new", environment="test")
        retired = DevelopmentKeyManager({"new": new}, "new", environment="test")
        first = await CredentialEncryptor(before).encrypt(plaintext, binding)
        assert await CredentialDecryptor(after).decrypt(first, binding) == plaintext
        next_binding = replace(binding, credential_version_id=uuid4())
        second = await CredentialEncryptor(after).encrypt(
            await CredentialDecryptor(after).decrypt(first, binding), next_binding
        )
        assert second.key_id == "new"
        assert await CredentialDecryptor(retired).decrypt(second, next_binding) == plaintext
        with pytest.raises(CredentialProtectionError):
            await CredentialDecryptor(retired).decrypt(first, binding)
        wrong = DevelopmentKeyManager({"old": new}, "old", environment="test")
        with pytest.raises(CredentialProtectionError):
            await CredentialDecryptor(wrong).decrypt(first, binding)

    asyncio.run(run())


def test_key_alias_and_wrapped_key_cannot_be_substituted() -> None:
    async def run() -> None:
        key = SecretBytes(secrets.token_bytes(32))
        keys = DevelopmentKeyManager({"first": key, "alias": key}, "first", environment="test")
        binding = context()
        encryptor, decryptor = CredentialEncryptor(keys), CredentialDecryptor(keys)
        first = await encryptor.encrypt(SecretBytes(b"synthetic first"), binding)
        second = await encryptor.encrypt(SecretBytes(b"synthetic second"), binding)
        for altered in (
            replace(first, key_id="alias"),
            replace(first, wrapped_key=second.wrapped_key),
        ):
            with pytest.raises(CredentialProtectionError):
                await decryptor.decrypt(altered, binding)

    asyncio.run(run())


@pytest.mark.parametrize("payload", [b"", b"x" * 16_385])
def test_plaintext_bound_is_exact(payload: bytes) -> None:
    with pytest.raises(CredentialProtectionError):
        asyncio.run(CredentialEncryptor(manager()).encrypt(SecretBytes(payload), context()))


def test_production_and_invalid_development_key_configuration_fail_closed() -> None:
    key = SecretBytes(secrets.token_bytes(32))
    for configured, active in (
        ({}, "key"),
        ({"key": key}, "missing"),
        ({"key": SecretBytes(b"short")}, "key"),
        ({"bad key": key}, "bad key"),
        ({f"key-{index}": key for index in range(5)}, "key-0"),
    ):
        with pytest.raises(CredentialProtectionError):
            DevelopmentKeyManager(configured, active, environment="test")
    with pytest.raises(CredentialProtectionError):
        DevelopmentKeyManager({"key": key}, "key", environment="production")


@pytest.mark.parametrize(
    "nonce,ciphertext,wrapped",
    [
        (b"", b"x" * 17, b"x" * 60),
        (b"x" * 12, b"", b"x" * 60),
        (b"x" * 12, b"x" * 16_401, b"x" * 60),
        (b"x" * 12, b"x" * 17, b""),
    ],
)
def test_invalid_envelope_sizes_are_rejected(
    nonce: bytes, ciphertext: bytes, wrapped: bytes
) -> None:
    with pytest.raises(CredentialProtectionError):
        asyncio.run(
            CredentialDecryptor(manager()).decrypt(
                CredentialEnvelope("synthetic", wrapped, nonce, ciphertext), context()
            )
        )
