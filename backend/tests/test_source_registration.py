import json

import pytest
from pydantic import ValidationError

from backend.app.connectors.network import SourceNetworkDenied, configured_endpoint
from backend.app.services.source_credentials import PostgresCredentials, PostgresSourceRegistration


def test_source_credentials_preserve_text_and_hide_secrets_from_repr_and_json() -> None:
    credentials = PostgresCredentials(username=" spaced reader ", password="  synthetic \u00e9  ")
    assert json.loads(credentials.plaintext().get_secret_value()) == {
        "username": " spaced reader ",
        "password": "  synthetic \u00e9  ",
    }
    assert "synthetic" not in repr(credentials)
    assert "synthetic" not in credentials.model_dump_json()


@pytest.mark.parametrize(
    "values",
    [
        {"username": "x" * 64, "password": "synthetic"},
        {"username": "\u00e9" * 32, "password": "synthetic"},
        {"username": "synthetic", "password": ""},
        {"username": "synthetic", "password": "\x00synthetic"},
        {"username": "synthetic", "password": "\ud800synthetic"},
        {"username": "synthetic", "password": "s" * 4097},
    ],
)
def test_source_credentials_reject_unsupported_values_without_error_disclosure(
    values: dict,
) -> None:
    with pytest.raises(ValidationError) as failure:
        PostgresCredentials(**values)
    assert "synthetic" not in str(failure.value)


@pytest.mark.parametrize(
    "changes",
    [
        {"port": True},
        {"port": "5432"},
        {"database_name": "\u00e9" * 32},
        {"database_name": "bad\nname"},
        {"options": "-c role=owner"},
        {"database_name": "\ud800"},
        {"name": "  "},
    ],
)
def test_source_registration_rejects_driver_options_or_invalid_identifiers(changes: dict) -> None:
    with pytest.raises(ValidationError):
        PostgresSourceRegistration(
            **{
                "name": "Synthetic",
                "host": "db.example.com",
                "database_name": "synthetic",
                "credentials": {"username": "synthetic", "password": "synthetic"},
                **changes,
            }
        )


def test_stored_endpoint_is_only_configured_not_connection_admission() -> None:
    allowed = frozenset({("DB.EXAMPLE.COM.", 5432)})
    assert configured_endpoint("db.example.com", 5432, allowed_endpoints=allowed) == (
        "db.example.com",
        5432,
    )
    for host in ("127.0.0.1", "168.63.129.16", "10.0.0.1"):
        with pytest.raises(SourceNetworkDenied):
            configured_endpoint(host, 5432, allowed_endpoints=frozenset({(host, 5432)}))
