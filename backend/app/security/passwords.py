from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError

# RFC 9106's memory-constrained Argon2id profile. Benchmark before public onboarding.
_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, type=Type.ID)


class InvalidPassword(ValueError):
    pass


def _validate(password: str) -> None:
    if not 15 <= len(password) <= 128:
        raise InvalidPassword("Passwords must contain 15 to 128 characters.")
    try:
        password.encode("utf-8")
    except UnicodeEncodeError as error:
        raise InvalidPassword("Passwords must contain valid Unicode.") from error


def hash_password(password: str) -> str:
    _validate(password)
    return _hasher.hash(password)


def verify_password(encoded_hash: str, password: str) -> bool:
    _validate(password)
    try:
        return _hasher.verify(encoded_hash, password)
    except VerifyMismatchError:
        return False


def needs_rehash(encoded_hash: str) -> bool:
    return _hasher.check_needs_rehash(encoded_hash)
