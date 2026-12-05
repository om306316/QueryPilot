import asyncio
import socket
from pathlib import Path
from unittest.mock import AsyncMock, patch

import psycopg
import pytest
from pydantic import SecretStr

from backend.app.connectors.network import AdmittedEndpoint, SourceNetworkDenied
from backend.app.connectors.postgres_transport import (
    SourceTransportUnavailable,
    _pinned_postgres_transport,
    postgres_source_transport,
    resolve_source_endpoint,
)

ALLOWLIST = frozenset({("source.example.com", 5432)})


@pytest.mark.parametrize("deny", [False, True])
def test_fresh_authority_callback_runs_after_dns_before_tls_connect(tmp_path: Path, deny) -> None:
    ca = tmp_path / "synthetic.crt"
    ca.touch()

    async def run() -> None:
        events = []

        async def dns(*args, **kwargs):
            events.append("dns")
            return [answer("8.8.8.8")]

        async def authority():
            events.append("authority")
            if deny:
                raise SourceNetworkDenied()

        connection = AsyncMock()

        async def connect(*args, **kwargs):
            events.append("connect")
            return connection

        with (
            patch.object(asyncio.get_running_loop(), "getaddrinfo", dns),
            patch.object(psycopg.AsyncConnection, "connect", connect),
        ):
            if deny:
                with pytest.raises(SourceNetworkDenied):
                    async with postgres_source_transport(
                        "source.example.com",
                        5432,
                        allowed_endpoints=ALLOWLIST,
                        database="synthetic",
                        username=SecretStr("synthetic"),
                        password=SecretStr("synthetic"),
                        trusted_ca=ca,
                        before_connect=authority,
                    ):
                        pytest.fail("Revoked authority must not connect")
                assert events == ["dns", "authority"]
                connection.close.assert_not_awaited()
            else:
                async with postgres_source_transport(
                    "source.example.com",
                    5432,
                    allowed_endpoints=ALLOWLIST,
                    database="synthetic",
                    username=SecretStr("synthetic"),
                    password=SecretStr("synthetic"),
                    trusted_ca=ca,
                    before_connect=authority,
                ):
                    assert events == ["dns", "authority", "connect"]
                connection.close.assert_awaited_once()

    asyncio.run(run())


def answer(address: str) -> tuple[object, ...]:
    return (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, 5432))


def test_resolution_checks_policy_before_dns_and_rejects_mixed_answers() -> None:
    async def run() -> None:
        resolver = AsyncMock(return_value=[answer("8.8.8.8"), answer("127.0.0.1")])
        with patch.object(asyncio.get_running_loop(), "getaddrinfo", resolver):
            with pytest.raises(SourceNetworkDenied):
                await resolve_source_endpoint(
                    "denied.example.com", 5432, allowed_endpoints=ALLOWLIST
                )
            resolver.assert_not_called()
            with pytest.raises(SourceNetworkDenied):
                await resolve_source_endpoint(
                    "source.example.com", 5432, allowed_endpoints=ALLOWLIST
                )

    asyncio.run(run())


def test_each_resolution_is_fresh_and_failures_are_sanitized() -> None:
    async def run() -> None:
        resolver = AsyncMock(
            side_effect=[
                [answer("8.8.8.8")],
                [answer("1.1.1.1")],
                OSError("sensitive resolver detail"),
                TimeoutError("sensitive deadline detail"),
            ]
        )
        with patch.object(asyncio.get_running_loop(), "getaddrinfo", resolver):
            first = await resolve_source_endpoint(
                "SOURCE.EXAMPLE.COM.", 5432, allowed_endpoints=ALLOWLIST
            )
            second = await resolve_source_endpoint(
                "source.example.com", 5432, allowed_endpoints=ALLOWLIST
            )
            assert first.addresses == ("8.8.8.8",) and second.addresses == ("1.1.1.1",)
            for _ in range(2):
                with pytest.raises(
                    SourceTransportUnavailable, match="^Source transport is unavailable.$"
                ) as error:
                    await resolve_source_endpoint(
                        "source.example.com", 5432, allowed_endpoints=ALLOWLIST
                    )
                assert error.value.__suppress_context__

    asyncio.run(run())


def test_transport_pins_one_ip_preserves_hostname_tls_and_closes_on_caller_failure(
    tmp_path: Path,
) -> None:
    ca = tmp_path / "trusted.crt"
    ca.write_text("synthetic unit-test trust file")

    async def run() -> None:
        connection = AsyncMock()
        connect = AsyncMock(return_value=connection)
        endpoint = AdmittedEndpoint("source.example.com", 5432, ("8.8.8.8", "1.1.1.1"))
        with patch.object(psycopg.AsyncConnection, "connect", connect):
            with pytest.raises(RuntimeError, match="caller"):
                async with _pinned_postgres_transport(
                    endpoint,
                    database="quoted db",
                    username=SecretStr("synthetic user"),
                    password=SecretStr("synthetic password"),
                    trusted_ca=ca,
                ) as actual:
                    assert actual is connection
                    raise RuntimeError("caller")
        connection.close.assert_awaited_once()
        assert connect.call_args.args == ("",)
        kwargs = connect.call_args.kwargs
        assert kwargs["host"] == "source.example.com"
        assert kwargs["hostaddr"] == "8.8.8.8"
        assert kwargs["sslmode"] == "verify-full" and kwargs["sslrootcert"] == str(ca)
        assert kwargs["require_auth"] == "scram-sha-256"
        assert kwargs["channel_binding"] == "require"
        assert "service" not in kwargs and kwargs["gssencmode"] == "disable"
        assert kwargs["sslcertmode"] == "disable"
        assert "default_transaction_read_only=on" in kwargs["options"]
        assert kwargs["dbname"] == "quoted db"

    asyncio.run(run())


@pytest.mark.parametrize("failure", [psycopg.OperationalError("sensitive DSN"), TimeoutError()])
def test_transport_failure_has_no_credential_or_driver_details(
    tmp_path: Path, failure: Exception
) -> None:
    ca = tmp_path / "trusted.crt"
    ca.touch()

    async def run() -> None:
        connect = AsyncMock(side_effect=failure)
        with patch.object(psycopg.AsyncConnection, "connect", connect):
            with pytest.raises(
                SourceTransportUnavailable, match="^Source transport is unavailable.$"
            ):
                async with _pinned_postgres_transport(
                    AdmittedEndpoint("source.example.com", 5432, ("8.8.8.8",)),
                    database="synthetic",
                    username=SecretStr("synthetic"),
                    password=SecretStr("synthetic"),
                    trusted_ca=ca,
                ):
                    pytest.fail("Failed transport must never yield a connection")
        connect.assert_awaited_once()

    asyncio.run(run())


def test_missing_operator_trust_fails_before_driver(tmp_path: Path) -> None:
    async def run() -> None:
        connect = AsyncMock()
        with patch.object(psycopg.AsyncConnection, "connect", connect):
            with pytest.raises(SourceTransportUnavailable):
                async with _pinned_postgres_transport(
                    AdmittedEndpoint("source.example.com", 5432, ("8.8.8.8",)),
                    database="synthetic",
                    username=SecretStr("synthetic"),
                    password=SecretStr("synthetic"),
                    trusted_ca=tmp_path / "absent.crt",
                ):
                    pytest.fail("Missing CA must not connect")
        connect.assert_not_called()

    asyncio.run(run())


def test_combined_transport_never_connects_after_resolution_denial(tmp_path: Path) -> None:
    async def run() -> None:
        resolver = AsyncMock(return_value=[answer("127.0.0.1")])
        connect = AsyncMock()
        with (
            patch.object(asyncio.get_running_loop(), "getaddrinfo", resolver),
            patch.object(psycopg.AsyncConnection, "connect", connect),
        ):
            with pytest.raises(SourceNetworkDenied):
                async with postgres_source_transport(
                    "source.example.com",
                    5432,
                    allowed_endpoints=ALLOWLIST,
                    database="synthetic",
                    username=SecretStr("synthetic"),
                    password=SecretStr("synthetic"),
                    trusted_ca=tmp_path / "ca.crt",
                ):
                    pytest.fail("Denied DNS answer must not reach a driver")
        connect.assert_not_called()

    asyncio.run(run())


@pytest.mark.parametrize(
    "variable", ["PGSERVICE", "PGSERVICEFILE", "PGOPTIONS", "PGSSLMODE", "PGPASSWORD"]
)
def test_ambient_libpq_configuration_is_denied_before_driver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variable: str
) -> None:
    monkeypatch.setenv(variable, "synthetic-ambient-value")

    async def run() -> None:
        connect = AsyncMock()
        with patch.object(psycopg.AsyncConnection, "connect", connect):
            with pytest.raises(SourceTransportUnavailable):
                async with _pinned_postgres_transport(
                    AdmittedEndpoint("source.example.com", 5432, ("8.8.8.8",)),
                    database="synthetic",
                    username=SecretStr("synthetic"),
                    password=SecretStr("synthetic"),
                    trusted_ca=tmp_path / "ca.crt",
                ):
                    pytest.fail("Ambient libpq configuration must not reach driver")
        connect.assert_not_called()

    asyncio.run(run())
