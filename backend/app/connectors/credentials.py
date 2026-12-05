import hashlib
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal, Protocol
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import SecretBytes

_MAX_PAYLOAD = 16_384
_DOMAIN = b"QueryPilot/source-credential/v1\x00"


class CredentialProtectionError(Exception):
    def __init__(self) -> None:
        super().__init__("Credential protection failed.")


@dataclass(frozen=True)
class CredentialContext:
    organization_id: UUID
    source_id: UUID
    credential_version_id: UUID

    def associated_data(self) -> bytes:
        return (
            _DOMAIN
            + self.organization_id.bytes
            + self.source_id.bytes
            + self.credential_version_id.bytes
        )


class EnvelopeContext(Protocol):
    def associated_data(self) -> bytes: ...


@dataclass(frozen=True)
class WrappedDataKey:
    key_id: str
    ciphertext: bytes = field(repr=False)


class DataKeyWrapper(Protocol):
    async def wrap(self, key: SecretBytes, context: bytes) -> WrappedDataKey: ...


class DataKeyUnwrapper(Protocol):
    async def unwrap(self, wrapped: WrappedDataKey, context: bytes) -> SecretBytes: ...


@dataclass(frozen=True)
class CredentialEnvelope:
    """Internal storage value, not an API response or log payload."""

    key_id: str
    wrapped_key: bytes = field(repr=False)
    nonce: bytes = field(repr=False)
    ciphertext: bytes = field(repr=False)
    version: int = 1


def _validate_wrapped(wrapped: WrappedDataKey) -> None:
    if (
        not 1 <= len(wrapped.key_id) <= 255
        or not wrapped.key_id.isascii()
        or any(ord(char) < 33 or ord(char) > 126 for char in wrapped.key_id)
        or not 1 <= len(wrapped.ciphertext) <= _MAX_PAYLOAD
    ):
        raise CredentialProtectionError()


def _payload_context(context: bytes, wrapped: WrappedDataKey) -> bytes:
    return (
        context
        + len(wrapped.key_id).to_bytes(2, "big")
        + wrapped.key_id.encode("ascii")
        + hashlib.sha256(wrapped.ciphertext).digest()
    )


class BoundedEnvelopeEncryptor:
    def __init__(self, wrapper: DataKeyWrapper, *, max_payload_bytes: int) -> None:
        if type(max_payload_bytes) is not int or not 1 <= max_payload_bytes <= 131072:
            raise CredentialProtectionError()
        self._wrapper = wrapper
        self._max_payload_bytes = max_payload_bytes

    async def encrypt(self, plaintext: SecretBytes, context: EnvelopeContext) -> CredentialEnvelope:
        if not 1 <= len(plaintext.get_secret_value()) <= self._max_payload_bytes:
            raise CredentialProtectionError()
        associated_data = context.associated_data()
        key = SecretBytes(secrets.token_bytes(32))
        wrapped = await self._wrapper.wrap(key, associated_data)
        _validate_wrapped(wrapped)
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(key.get_secret_value()).encrypt(
            nonce, plaintext.get_secret_value(), _payload_context(associated_data, wrapped)
        )
        return CredentialEnvelope(wrapped.key_id, wrapped.ciphertext, nonce, ciphertext)


class BoundedEnvelopeDecryptor:
    def __init__(self, unwrapper: DataKeyUnwrapper, *, max_payload_bytes: int) -> None:
        if type(max_payload_bytes) is not int or not 1 <= max_payload_bytes <= 131072:
            raise CredentialProtectionError()
        self._unwrapper = unwrapper
        self._max_payload_bytes = max_payload_bytes

    async def decrypt(self, envelope: CredentialEnvelope, context: EnvelopeContext) -> SecretBytes:
        wrapped = WrappedDataKey(envelope.key_id, envelope.wrapped_key)
        _validate_wrapped(wrapped)
        if (
            type(envelope.version) is not int
            or envelope.version != 1
            or len(envelope.nonce) != 12
            or not 17 <= len(envelope.ciphertext) <= self._max_payload_bytes + 16
        ):
            raise CredentialProtectionError()
        associated_data = context.associated_data()
        key = await self._unwrapper.unwrap(wrapped, associated_data)
        if len(key.get_secret_value()) != 32:
            raise CredentialProtectionError()
        try:
            plaintext = AESGCM(key.get_secret_value()).decrypt(
                envelope.nonce, envelope.ciphertext, _payload_context(associated_data, wrapped)
            )
        except InvalidTag:
            raise CredentialProtectionError() from None
        return SecretBytes(plaintext)


class CredentialEncryptor(BoundedEnvelopeEncryptor):
    def __init__(self, wrapper: DataKeyWrapper) -> None:
        super().__init__(wrapper, max_payload_bytes=_MAX_PAYLOAD)


class CredentialDecryptor(BoundedEnvelopeDecryptor):
    def __init__(self, unwrapper: DataKeyUnwrapper) -> None:
        super().__init__(unwrapper, max_payload_bytes=_MAX_PAYLOAD)


class DevelopmentKeyManager:
    """Synthetic development only; never a production KMS or process isolation boundary."""

    def __init__(
        self,
        keys: Mapping[str, SecretBytes],
        active_key_id: str,
        *,
        environment: Literal["development", "test", "production"],
    ) -> None:
        if environment not in {"development", "test"}:
            raise CredentialProtectionError()
        if not 1 <= len(keys) <= 4 or active_key_id not in keys:
            raise CredentialProtectionError()
        for key_id, key in keys.items():
            _validate_wrapped(WrappedDataKey(key_id, b"validation"))
            if len(key.get_secret_value()) != 32:
                raise CredentialProtectionError()
        self._keys = dict(keys)
        self._active_key_id = active_key_id

    async def wrap(self, key: SecretBytes, context: bytes) -> WrappedDataKey:
        if len(key.get_secret_value()) != 32:
            raise CredentialProtectionError()
        nonce = secrets.token_bytes(12)
        key_id = self._active_key_id
        ciphertext = AESGCM(self._keys[key_id].get_secret_value()).encrypt(
            nonce, key.get_secret_value(), context + b"\x00wrapped-key\x00" + key_id.encode("ascii")
        )
        return WrappedDataKey(key_id, nonce + ciphertext)

    async def unwrap(self, wrapped: WrappedDataKey, context: bytes) -> SecretBytes:
        _validate_wrapped(wrapped)
        key = self._keys.get(wrapped.key_id)
        if key is None or len(wrapped.ciphertext) != 60:
            raise CredentialProtectionError()
        try:
            plaintext = AESGCM(key.get_secret_value()).decrypt(
                wrapped.ciphertext[:12],
                wrapped.ciphertext[12:],
                context + b"\x00wrapped-key\x00" + wrapped.key_id.encode("ascii"),
            )
        except InvalidTag:
            raise CredentialProtectionError() from None
        return SecretBytes(plaintext)
