import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from pydantic import SecretBytes

from backend.app.connectors.credentials import CredentialProtectionError
from backend.app.connectors.postgres_catalog import RelationName, SourceCatalogRejected
from backend.app.services.catalog_discovery import (
    CatalogDiscovery,
    NativeMetadataReader,
    SourceTarget,
    decode_source_credentials,
)
from backend.app.services.source_credentials import PostgresCredentials


def test_canonical_credentials_decode_without_exposing_secrets() -> None:
    credentials = PostgresCredentials(username="synthetic_reader", password="synthetic_only")
    restored = decode_source_credentials(credentials.plaintext())
    assert restored.username.get_secret_value() == "synthetic_reader"
    assert restored.password.get_secret_value() == "synthetic_only"
    assert "synthetic_reader" not in repr(restored)
    assert "synthetic_only" not in repr(restored)


@pytest.mark.parametrize(
    "payload",
    [
        b"not JSON",
        b"[]",
        b'{"username":"reader"}',
        b'{"username":"","password":"synthetic"}',
        b'{"username":"reader","password":null}',
        b'{"username":"reader","password":"synthetic","extra":1}',
        b'{"password":"synthetic","username":"reader"}',
        b'{"username": "reader","password":"synthetic"}',
        b'{"username":"reader","password":"first","password":"second"}',
        b'{"username":"reader","password":"synthetic"}\n',
    ],
)
def test_noncanonical_or_invalid_credentials_are_rejected_safely(payload: bytes) -> None:
    with pytest.raises(CredentialProtectionError) as error:
        decode_source_credentials(SecretBytes(payload))
    assert payload.decode(errors="replace") not in str(error.value)


@pytest.mark.parametrize(
    "selection",
    [
        (),
        (RelationName("pg_catalog", "pg_class"),),
        (RelationName("commerce", "orders"),) * 2,
        (RelationName("commerce", "orders; SELECT 1"),),
    ],
)
def test_invalid_selection_never_resolves_credentials_or_opens_transport(selection) -> None:
    async def run() -> None:
        publisher, native = AsyncMock(), AsyncMock()
        discovery = CatalogDiscovery(AsyncMock(), AsyncMock(), native, publisher)
        with pytest.raises(SourceCatalogRejected, match="selection"):
            await discovery.discover(AsyncMock(), uuid4(), selection)
        publisher.head_revision.assert_not_awaited()
        native.discover.assert_not_awaited()
        reader = NativeMetadataReader(
            allowed_endpoints=frozenset({("db.example.com", 5432)}),
            trusted_ca=Path("C:\\synthetic\\ca.pem"),
        )
        target = SourceTarget(uuid4(), uuid4(), "db.example.com", 5432, "synthetic")
        with patch("backend.app.services.catalog_discovery.postgres_source_transport") as transport:
            with pytest.raises(SourceCatalogRejected, match="selection"):
                await reader.discover(
                    target, PostgresCredentials(username="reader", password="synthetic"), selection
                )
            transport.assert_not_called()

    asyncio.run(run())
