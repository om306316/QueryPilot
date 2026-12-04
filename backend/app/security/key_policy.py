from enum import StrEnum

from backend.app.security.authorization import AccessDenied, Permission

KEY_SCOPES = frozenset(
    {
        Permission.READ_ORGANIZATION,
        Permission.READ_MEMBERS,
        Permission.READ_AUDIT,
    }
)


class KeyAction(StrEnum):
    CREATED = "api_key.created"
    ROTATED = "api_key.rotated"
    REVOKED = "api_key.revoked"


class InvalidAPIKey(AccessDenied):
    def __init__(self) -> None:
        super().__init__("API key is unavailable.")


class APIKeyConflict(Exception):
    pass
