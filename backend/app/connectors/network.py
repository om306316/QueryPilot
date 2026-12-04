import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import islice

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_AZURE_PLATFORM_ADDRESS = ipaddress.ip_address("168.63.129.16")


class SourceNetworkDenied(Exception):
    def __init__(self) -> None:
        super().__init__("Source endpoint is not permitted.")


@dataclass(frozen=True)
class AdmittedEndpoint:
    host: str
    port: int
    addresses: tuple[str, ...]


def _host(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 253
        or not value.isascii()
        or "%" in value
    ):
        raise SourceNetworkDenied()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    canonical = value.lower().removesuffix(".")
    if any(_LABEL.fullmatch(label) is None for label in canonical.split(".")):
        raise SourceNetworkDenied()
    return canonical


def _endpoint(host: str, port: int) -> tuple[str, int]:
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise SourceNetworkDenied()
    return _host(host), port


def _address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        raise SourceNetworkDenied()
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise SourceNetworkDenied() from None
    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or address == _AZURE_PLATFORM_ADDRESS
    ):
        raise SourceNetworkDenied()
    if isinstance(address, ipaddress.IPv6Address) and (
        address.ipv4_mapped is not None
        or address.sixtofour is not None
        or address.teredo is not None
    ):
        raise SourceNetworkDenied()
    return address


def admit_endpoint(
    host: str,
    port: int,
    resolved_addresses: Iterable[str],
    *,
    allowed_endpoints: frozenset[tuple[str, int]],
) -> AdmittedEndpoint:
    """Validate a trusted resolver snapshot; drivers must still pin these exact addresses."""
    endpoint = configured_endpoint(host, port, allowed_endpoints=allowed_endpoints)
    values = tuple(islice(resolved_addresses, 17))
    if not 1 <= len(values) <= 16:
        raise SourceNetworkDenied()
    addresses = tuple(dict.fromkeys(str(_address(value)) for value in values))
    try:
        literal = ipaddress.ip_address(endpoint[0])
    except ValueError:
        literal = None
    if literal is not None and addresses != (str(literal),):
        raise SourceNetworkDenied()
    return AdmittedEndpoint(endpoint[0], endpoint[1], addresses)


def configured_endpoint(
    host: str, port: int, *, allowed_endpoints: frozenset[tuple[str, int]]
) -> tuple[str, int]:
    """Validate stored configuration only; this does not authorize a connection."""
    endpoint = _endpoint(host, port)
    if len(allowed_endpoints) > 100:
        raise ValueError("Source endpoint allowlist exceeds 100 entries")
    allowed = {_endpoint(name, number) for name, number in allowed_endpoints}
    if endpoint not in allowed:
        raise SourceNetworkDenied()
    try:
        literal = ipaddress.ip_address(endpoint[0])
    except ValueError:
        literal = None
    if literal is not None:
        _address(endpoint[0])
    return endpoint
