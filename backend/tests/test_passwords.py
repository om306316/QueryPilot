import pytest
from argon2.exceptions import InvalidHashError

from backend.app.security.passwords import (
    InvalidPassword,
    hash_password,
    needs_rehash,
    verify_password,
)


def test_argon2id_roundtrip_salt_and_no_password_normalization() -> None:
    password = "  a sufficiently long password  "
    encoded = hash_password(password)
    assert encoded.startswith("$argon2id$")
    assert verify_password(encoded, password)
    assert not verify_password(encoded, password.strip())
    assert encoded != hash_password(password)
    assert not needs_rehash(encoded)
    with pytest.raises(InvalidHashError):
        verify_password("not-a-stored-hash", password)


@pytest.mark.parametrize("password", ["short", "x" * 129, "x" * 15 + "\ud800"])
def test_password_bounds_before_expensive_hash(password: str) -> None:
    with pytest.raises(InvalidPassword):
        hash_password(password)
    with pytest.raises(InvalidPassword):
        verify_password("not-a-stored-hash", password)
