from uuid import uuid4

import pytest
from pydantic import ValidationError

from backend.tests.test_foundation import Readiness, client_for, settings


@pytest.mark.parametrize(
    "changes",
    [
        {"intake_registration_enabled": True},
        {
            "intake_registration_enabled": True,
            "local_auth_enabled": True,
            "auth_origin": "https://test",
            "environment": "production",
        },
    ],
)
def test_intake_metadata_requires_explicit_development_authentication(changes) -> None:
    with pytest.raises(ValidationError):
        settings(**changes)


@pytest.mark.anyio
async def test_intake_routes_stay_disabled_and_no_runner_route_exists() -> None:
    async with client_for(settings(), Readiness(True)) as client:
        assert (await client.post(f"/api/v1/questions/{uuid4()}/requests")).status_code == 404
        assert (await client.get(f"/api/v1/intake-requests/{uuid4()}")).status_code == 404
        assert (await client.post(f"/api/v1/intake-requests/{uuid4()}/claim")).status_code == 404
