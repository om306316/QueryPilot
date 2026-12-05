import asyncio
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import SecretStr

from ai_engine.demo.postgres import initialize_demo
from backend.app.connectors.catalog_document import decode_catalog_document
from backend.app.connectors.network import AdmittedEndpoint
from backend.app.connectors.postgres_catalog import RelationName
from backend.app.connectors.postgres_transport import (
    SourceTransportUnavailable,
    _pinned_postgres_transport,
)
from backend.app.services.catalog_discovery import NativeMetadataReader, SourceTarget
from backend.app.services.source_credentials import PostgresCredentials
from backend.tests.demo_database import demo_database
from backend.tests.test_source_catalog_postgres import reader

CA_PATH = os.environ.get("QUERYPILOT_TEST_SOURCE_CA")
pytestmark = pytest.mark.skipif(
    not CA_PATH, reason="Requires the disposable CI PostgreSQL TLS fixture"
)


def test_real_transport_pins_ip_checks_tls_hostname_and_enforces_readonly_defaults(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    assert CA_PATH is not None
    ca = Path(CA_PATH)
    # Deliberately test the internal driver primitive against the disposable loopback
    # service. Production network admission rejects loopback; it is not relaxed here.
    endpoint = AdmittedEndpoint("source.example.test", 5432, ("127.0.0.1",))
    for name, value in {
        "PGHOST": "unreachable.example.test",
        "PGHOSTADDR": "192.0.2.1",
        "PGDATABASE": "wrong_database",
        "PGUSER": "wrong_user",
        "PGPASSWORD": "wrong_password",
        "PGSERVICE": "must_not_load_a_service",
        "PGOPTIONS": "-c default_transaction_read_only=off",
        "PGSSLMODE": "disable",
        "PGSSLROOTCERT": "must_not_load_a_trust_file",
    }.items():
        monkeypatch.setenv(name, value)

    async def run() -> None:
        arguments = {
            "database": "querypilot_test",
            "username": SecretStr("querypilot"),
            "password": SecretStr("ci-only-password"),
            "trusted_ca": ca,
        }
        with pytest.raises(SourceTransportUnavailable):
            async with _pinned_postgres_transport(endpoint, **arguments):
                pytest.fail("Ambient libpq configuration must fail closed")
        for name in list(os.environ):
            if name.upper().startswith("PG"):
                monkeypatch.delenv(name)
        async with _pinned_postgres_transport(endpoint, **arguments) as connection:
            assert connection.info.hostaddr == "127.0.0.1"
            assert connection.info.host == "source.example.test"
            assert await (await connection.execute("SHOW transaction_read_only")).fetchone() == (
                "on",
            )
            assert await (await connection.execute("SHOW statement_timeout")).fetchone() == ("5s",)
            cursor = await connection.execute(
                "SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()"
            )
            assert await cursor.fetchone() == (True,)
            with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
                await connection.execute("CREATE TABLE must_not_exist (value integer)")
        assert connection.closed
        with pytest.raises(SourceTransportUnavailable):
            async with _pinned_postgres_transport(
                AdmittedEndpoint("wrong-name.example.test", 5432, ("127.0.0.1",)), **arguments
            ):
                pytest.fail("A valid CA cannot authorize a different server hostname")
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Unrelated synthetic CA")])
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC) - timedelta(days=1))
            .not_valid_after(datetime.now(UTC) + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256())
        )
        unrelated = tmp_path / "unrelated.crt"
        await asyncio.to_thread(
            unrelated.write_bytes,
            certificate.public_bytes(serialization.Encoding.PEM),
        )
        arguments["trusted_ca"] = unrelated
        with pytest.raises(SourceTransportUnavailable):
            async with _pinned_postgres_transport(endpoint, **arguments):
                pytest.fail("Untrusted server certificate must not connect")

    asyncio.run(run())


def test_native_metadata_port_composes_actual_tls_and_bounded_catalog(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert CA_PATH is not None
    ca = Path(CA_PATH)
    with demo_database() as operator:
        initialize_demo(operator)
        with reader(operator) as (role, _):
            target = SourceTarget(
                uuid4(), uuid4(), "source.example.test", 5432, operator.info.dbname
            )

            def fixture_transport(host, port, **arguments):
                assert host == target.host and port == target.port
                assert arguments.pop("allowed_endpoints") == frozenset({(target.host, target.port)})
                return _pinned_postgres_transport(
                    AdmittedEndpoint(host, port, ("127.0.0.1",)), **arguments
                )

            # Only the disposable fixture bypasses production loopback admission.
            monkeypatch.setattr(
                "backend.app.services.catalog_discovery.postgres_source_transport",
                fixture_transport,
            )

            async def run() -> None:
                native = NativeMetadataReader(
                    allowed_endpoints=frozenset({(target.host, target.port)}), trusted_ca=ca
                )
                value = await native.discover(
                    target,
                    PostgresCredentials(username=role, password="catalog-ci-only-password"),
                    (RelationName("commerce", "orders"),),
                )
                catalog = decode_catalog_document(value)
                assert len(catalog.relations) == 1
                assert catalog.relations[0].primary_key == ("order_id",)
                assert len(catalog.relations[0].columns) == 5
                assert catalog.foreign_keys == ()

            asyncio.run(run())
