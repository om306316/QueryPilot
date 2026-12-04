from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID


class Role(StrEnum):
    ADMIN = "ADMIN"
    ANALYST = "ANALYST"
    VIEWER = "VIEWER"


class Permission(StrEnum):
    READ_ORGANIZATION = "organization.read"
    READ_MEMBERS = "members.read"
    UPDATE_MEMBERS = "members.update"
    READ_AUDIT = "audit.read"
    MANAGE_API_KEYS = "api_keys.manage"
    MANAGE_SOURCES = "sources.manage"


class AccessDenied(Exception):
    """A safe error without resource names, emails or existence details."""


@dataclass(frozen=True)
class VerifiedIdentity:
    """Internal identity-resolver output, never constructed from HTTP selectors."""

    user_id: UUID
    organization_id: UUID
    auth_revision: int = 1
    credential_permissions: frozenset[Permission] | None = None
    credential_id: UUID | None = None
    credential_revision: int | None = None


@dataclass(frozen=True)
class TenantAccess:
    user_id: UUID
    organization_id: UUID
    membership_id: UUID
    role: Role
    membership_revision: int
    credential_permissions: frozenset[Permission] | None = None
    credential_id: UUID | None = None
    credential_revision: int | None = None


def require_permission(access: TenantAccess, permission: Permission) -> None:
    if (
        access.credential_permissions is not None
        and permission not in access.credential_permissions
    ):
        raise AccessDenied("Permission denied.")
    if permission == Permission.READ_ORGANIZATION or access.role == Role.ADMIN:
        return
    raise AccessDenied("Permission denied.")
