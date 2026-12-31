from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from app.security.destination_pinning import (
    DestinationPinningError,
    PinnedDestination,
    pin_resolved_destination,
    prepare_destination,
    build_connection_arguments,
)

from app.security.dns_resolver import (
    ResolvedDestination,
    DNSResolutionError,
)

from app.security.ip_validator import (
    IPValidationError,
)

from app.security.url_validator import (
    URLValidationError,
)


def make_destination(
    addresses=("8.8.8.8",),
    hostname="example.com",
    port=443,
):

    return ResolvedDestination(
        hostname=hostname,
        port=port,
        addresses=addresses,
    )


# 1. Address selection - 6 tests

@pytest.mark.parametrize(
    "addresses,family,expected",
    [
        (
            ("8.8.8.8",),
            "IPv4",
            "8.8.8.8",
        ),
        (
            ("2606:4700::1111",),
            "IPv6",
            "2606:4700::1111",
        ),
        (
            ("8.8.8.8", "2606:4700::1111"),
            "IPv4",
            "8.8.8.8",
        ),
        (
            ("8.8.8.8", "2606:4700::1111"),
            "IPv6",
            "2606:4700::1111",
        ),
        (
            ("2606:4700::1111",),
            "IPv4",
            "2606:4700::1111",
        ),
        (
            ("8.8.8.8",),
            "IPv6",
            "8.8.8.8",
        ),
    ],
)
def test_address_selection(
    addresses,
    family,
    expected,
):

    result = pin_resolved_destination(
        make_destination(addresses),
        preferred_family=family,
    )

    assert result.ip_address == expected

    assert result.hostname == "example.com"

    assert result.port == 443


# 2. Restricted addresses - 6 tests

@pytest.mark.parametrize(
    "addresses",
    [
        ("127.0.0.1",),
        ("10.0.0.1",),
        ("169.254.169.254",),
        ("::1",),
        ("8.8.8.8", "192.168.1.1"),
        ("8.8.8.8", "::ffff:8.8.8.8"),
    ],
)
def test_restricted_addresses(addresses):

    with pytest.raises(IPValidationError):

        pin_resolved_destination(
            make_destination(addresses)
        )


# 3. Connection formatting - 4 tests

@pytest.mark.parametrize(
    "address,expected",
    [
        (
            "8.8.8.8",
            "8.8.8.8:443",
        ),
        (
            "1.1.1.1",
            "1.1.1.1:443",
        ),
        (
            "2606:4700::1111",
            "[2606:4700::1111]:443",
        ),
        (
            "2001:4860:4860::8888",
            "[2001:4860:4860::8888]:443",
        ),
    ],
)
def test_connection_formatting(
    address,
    expected,
):

    result = pin_resolved_destination(
        make_destination((address,))
    )

    assert result.connect_address == expected


# 4. Destination policy - 6 tests

def test_invalid_port():

    with pytest.raises(DestinationPinningError):

        pin_resolved_destination(
            make_destination(port=8443)
        )


def test_invalid_family():

    with pytest.raises(DestinationPinningError):

        pin_resolved_destination(
            make_destination(),
            preferred_family="IPv7",
        )


def test_empty_addresses():

    with pytest.raises(IPValidationError):

        pin_resolved_destination(
            make_destination(())
        )


def test_invalid_hostname():

    with pytest.raises(URLValidationError):

        pin_resolved_destination(
            make_destination(
                hostname="localhost"
            )
        )


def test_invalid_destination_type():

    with pytest.raises(DestinationPinningError):

        pin_resolved_destination(
            "example.com"
        )


def test_hostname_normalization():

    result = pin_resolved_destination(
        make_destination(
            hostname="EXAMPLE.COM"
        )
    )

    assert result.hostname == "example.com"


# 5. Immutability and construction - 4 tests

def test_destination_immutable():

    result = pin_resolved_destination(
        make_destination()
    )

    with pytest.raises(FrozenInstanceError):

        result.ip_address = "127.0.0.1"


def test_direct_private_ip_rejected():

    with pytest.raises(IPValidationError):

        PinnedDestination(
            hostname="example.com",
            ip_address="127.0.0.1",
        )


def test_direct_invalid_port_rejected():

    with pytest.raises(DestinationPinningError):

        PinnedDestination(
            hostname="example.com",
            ip_address="8.8.8.8",
            port=8443,
        )


def test_direct_invalid_hostname_rejected():

    with pytest.raises(URLValidationError):

        PinnedDestination(
            hostname="localhost",
            ip_address="8.8.8.8",
        )


# 6. Integration and arguments - 4 tests

def test_resolve_only_once():

    with patch(
        "app.security.destination_pinning."
        "resolve_public_destination",
        return_value=make_destination(),
    ) as mocked_resolver:

        result = prepare_destination(
            "https://example.com"
        )

        arguments = build_connection_arguments(
            result
        )

        mocked_resolver.assert_called_once()

        assert arguments[1] == "8.8.8.8:443"


def test_dns_failure_propagates():

    with patch(
        "app.security.destination_pinning."
        "resolve_public_destination",
        side_effect=DNSResolutionError(
            "DNS resolution failed."
        ),
    ):

        with pytest.raises(DNSResolutionError):

            prepare_destination(
                "https://example.com"
            )


def test_connection_arguments():

    result = pin_resolved_destination(
        make_destination()
    )

    assert build_connection_arguments(
        result
    ) == (
        "-connect",
        "8.8.8.8:443",
        "-servername",
        "example.com",
        "-verify_hostname",
        "example.com",
    )


def test_unpinned_arguments_rejected():

    with pytest.raises(DestinationPinningError):

        build_connection_arguments(
            make_destination()
        )
