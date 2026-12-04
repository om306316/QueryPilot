from uuid import uuid4

import pytest

from backend.app.security.authorization import (
    AccessDenied,
    Permission,
    Role,
    TenantAccess,
    require_permission,
)


@pytest.mark.parametrize("role", list(Role))
@pytest.mark.parametrize("permission", list(Permission))
def test_non_admin_cannot_read_members_or_audit(role: Role, permission: Permission) -> None:
    access = TenantAccess(uuid4(), uuid4(), uuid4(), role, 1)
    if role == Role.ADMIN or permission == Permission.READ_ORGANIZATION:
        require_permission(access, permission)
    else:
        with pytest.raises(AccessDenied, match="Permission denied"):
            require_permission(access, permission)
