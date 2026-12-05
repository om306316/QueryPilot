import asyncio
import os
import socket
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import psycopg
from psycopg.rows import TupleRow
from pydantic import SecretStr

from backend.app.connectors.network import (
    AdmittedEndpoint,
    SourceNetworkDenied,
    admit_endpoint,
    configured_endpoint,
)


class SourceTransportUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Source transport is unavailable.")


async def resolve_source_endpoint(
    host: str, port: int, *, allowed_endpoints: frozenset[tuple[str, int]]
) -> AdmittedEndpoint:
    """Resolve immediately before connecting; never cache the admission result."""
    host, port = configured_endpoint(host, port, allowed_endpoints=allowed_endpoints)
    try:
        async with asyncio.timeout(3):
            records = await asyncio.get_running_loop().getaddrinfo(
                host,
                port,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP,
            )
    except (OSError, TimeoutError):
        raise SourceTransportUnavailable() from None
    return admit_endpoint(
        host,
        port,
        (str(record[4][0]) for record in records),
        allowed_endpoints=allowed_endpoints,
    )


@asynccontextmanager
async def postgres_source_transport(
    host: str,
    port: int,
    *,
    allowed_endpoints: frozenset[tuple[str, int]],
    database: str,
    username: SecretStr,
    password: SecretStr,
    trusted_ca: Path,
    before_connect: Callable[[], Awaitable[None]] | None = None,
) -> AsyncIterator[psycopg.AsyncConnection[TupleRow]]:
    endpoint = await resolve_source_endpoint(host, port, allowed_endpoints=allowed_endpoints)
    async with _pinned_postgres_transport(
        endpoint,
        database=database,
        username=username,
        password=password,
        trusted_ca=trusted_ca,
        before_connect=before_connect,
    ) as connection:
        yield connection


@asynccontextmanager
async def _pinned_postgres_transport(
    endpoint: AdmittedEndpoint,
    *,
    database: str,
    username: SecretStr,
    password: SecretStr,
    trusted_ca: Path,
    before_connect: Callable[[], Awaitable[None]] | None = None,
) -> AsyncIterator[psycopg.AsyncConnection[TupleRow]]:
    """Internal transport only: does not authorize queries or verify source isolation."""
    if any(name.upper().startswith("PG") for name in os.environ):
        raise SourceTransportUnavailable()
    if not username.get_secret_value() or not password.get_secret_value():
        raise SourceTransportUnavailable()
    if not trusted_ca.is_absolute():
        raise SourceTransportUnavailable()
    if not endpoint.addresses:
        raise SourceNetworkDenied()
    try:
        async with asyncio.timeout(8):
            if not await asyncio.to_thread(trusted_ca.is_file):
                raise SourceTransportUnavailable()
            if before_connect is not None:
                await before_connect()
            connection = await psycopg.AsyncConnection.connect(
                "",
                host=endpoint.host,
                hostaddr=endpoint.addresses[0],
                port=endpoint.port,
                dbname=database,
                user=username.get_secret_value(),
                password=password.get_secret_value(),
                sslmode="verify-full",
                sslrootcert=str(trusted_ca),
                sslcertmode="disable",
                ssl_min_protocol_version="TLSv1.2",
                sslcompression=0,
                gssencmode="disable",
                require_auth="scram-sha-256",
                channel_binding="require",
                connect_timeout=5,
                application_name="querypilot-source-probe",
                options=(
                    "-c default_transaction_read_only=on "
                    "-c statement_timeout=5000 -c lock_timeout=1000 "
                    "-c idle_in_transaction_session_timeout=5000 "
                    "-c search_path=pg_catalog"
                ),
                autocommit=True,
            )
    except (psycopg.Error, OSError, TimeoutError):
        raise SourceTransportUnavailable() from None
    try:
        yield connection
    finally:
        await connection.close()
