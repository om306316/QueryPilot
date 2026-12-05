from uuid import uuid4

import pytest
from pydantic import ValidationError

from backend.app.schemas.catalogs import CatalogColumnGrantInput
from backend.tests.test_foundation import Readiness, client_for, settings


@pytest.mark.parametrize(
    "overrides",
    [
        {"catalog_metadata_enabled": True},
        {
            "catalog_metadata_enabled": True,
            "environment": "production",
            "local_auth_enabled": True,
            "auth_origin": "https://test",
        },
    ],
)
def test_catalog_delivery_requires_explicit_development_authentication(overrides) -> None:
    with pytest.raises(ValidationError):
        settings(**overrides)


@pytest.mark.anyio
async def test_catalog_delivery_is_disabled_without_opening_any_service() -> None:
    async with client_for(settings(), Readiness(True)) as client:
        path = f"/api/v1/data-sources/{uuid4()}/catalog"
        assert (await client.get(path)).status_code == 404
        assert (
            await client.post(path + "/column-policies", json={"private": "do-not-echo"})
        ).status_code == 404
        assert (
            await client.delete(path + f"/column-policies/{uuid4()}?expected_revision=1")
        ).status_code == 404


def payload():
    return {
        "membership_id": str(uuid4()),
        "selection": [{"name": {"schema": "commerce", "table": "orders"}, "columns": ["id"]}],
        "expected_revision": 0,
        "expected_eligibility_revision": 1,
        "expected_catalog_version_id": str(uuid4()),
    }


@pytest.mark.parametrize(
    "changes",
    [
        {"scope": "query.execute"},
        {"selection": []},
        {"expected_revision": True},
        {"expected_eligibility_revision": "1"},
        {
            "selection": [
                {"name": {"schema": "commerce", "table": "orders"}, "columns": ["id", "id"]}
            ]
        },
        {"selection": [{"name": {"schema": "commerce", "table": "orders"}, "columns": ["id"]}] * 2},
        {
            "selection": [
                {"name": {"schema": "commerce", "table": "orders; SELECT 1"}, "columns": ["id"]}
            ]
        },
        {"selection": [{"name": {"schema": "commerce", "table": "orders"}, "columns": [1]}]},
    ],
)
def test_catalog_policy_http_contract_rejects_scope_and_unbounded_or_ambiguous_selection(
    changes,
) -> None:
    with pytest.raises(ValidationError):
        CatalogColumnGrantInput.model_validate(payload() | changes)
