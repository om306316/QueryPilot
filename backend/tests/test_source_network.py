import pytest

from backend.app.connectors.network import SourceNetworkDenied, admit_endpoint

ALLOWLIST = frozenset({("analytics.example.com", 5432)})


def test_exact_endpoint_admission_canonicalizes_and_preserves_a_bounded_address_set() -> None:
    result = admit_endpoint(
        "ANALYTICS.EXAMPLE.COM.",
        5432,
        ["8.8.8.8", "2606:4700:4700::1111", "8.8.8.8"],
        allowed_endpoints=ALLOWLIST,
    )
    assert result.host == "analytics.example.com"
    assert result.port == 5432
    assert result.addresses == ("8.8.8.8", "2606:4700:4700::1111")


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.169.254",
        "168.63.129.16",
        "100.100.100.200",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "192.0.2.1",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:8.8.8.8",
        "2002:0808:0808::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "fe80::1%12",
        "not-an-address",
    ],
)
def test_mixed_dns_answers_reject_the_entire_snapshot(address: str) -> None:
    with pytest.raises(SourceNetworkDenied):
        admit_endpoint(
            "analytics.example.com",
            5432,
            ["8.8.8.8", address],
            allowed_endpoints=ALLOWLIST,
        )


@pytest.mark.parametrize(
    "host,port",
    [
        ("other.example.com", 5432),
        ("analytics.example.com", 3306),
        ("analytics.example.com", 0),
        ("analytics.example.com", 65536),
        ("analytics.example.com", True),
        ("analytics.example.com", 5432.0),
        ("analytics.example.com..", 5432),
        ("user@analytics.example.com", 5432),
        ("analytics.example.com/path", 5432),
        ("/var/run/postgresql", 5432),
        ("host=analytics.example.com", 5432),
        (" analytics.example.com", 5432),
        ("an\u00e1lytics.example.com", 5432),
    ],
)
def test_unapproved_or_ambiguous_endpoint_is_rejected(host: str, port: int) -> None:
    with pytest.raises(SourceNetworkDenied):
        admit_endpoint(host, port, ["8.8.8.8"], allowed_endpoints=ALLOWLIST)


def test_literal_addresses_must_match_and_resolution_cannot_be_empty_or_unbounded() -> None:
    literal_allowlist = frozenset({("8.8.8.8", 5432)})
    assert admit_endpoint(
        "8.8.8.8", 5432, ["8.8.8.8"], allowed_endpoints=literal_allowlist
    ).addresses == ("8.8.8.8",)
    with pytest.raises(SourceNetworkDenied):
        admit_endpoint("8.8.8.8", 5432, ["1.1.1.1"], allowed_endpoints=literal_allowlist)
    for addresses in ([], ["8.8.8.8"] * 17):
        with pytest.raises(SourceNetworkDenied):
            admit_endpoint("analytics.example.com", 5432, addresses, allowed_endpoints=ALLOWLIST)
