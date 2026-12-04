from enum import StrEnum

from backend.app.security.authorization import AccessDenied


class SourceAction(StrEnum):
    REGISTERED = "source.registered"
    CREDENTIAL_ROTATED = "source.credential.rotated"
    REVOKED = "source.revoked"


class SourceUnavailable(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Source is unavailable.")


class SourceConflict(Exception):
    pass
