import pytest

from app.security.ip_validator import (
    IPValidationError,
    validate_public_ip,
    is_public_ip,
    validate_public_addresses,
)


# 1. Public addresses - 6 tests

@pytest.mark.parametrize(
    "address",
    [
        "8.8.8.8",
        "1.1.1.1",
        "9.9.9.9",
        "2606:4700::1111",
        "2001:4860:4860::8888",
        "2620:fe::fe",
    ],
)
def test_public_addresses(address):

    assert validate_public_ip(address) == address

    assert is_public_ip(address) is True


# 2. Restricted IPv4 - 16 tests

@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.1.1",
        "192.0.0.9",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "127.255.255.254",
    ],
)
def test_restricted_ipv4(address):

    with pytest.raises(IPValidationError):

        validate_public_ip(address)

    assert is_public_ip(address) is False


# 3. Restricted IPv6 - 12 tests

@pytest.mark.parametrize(
    "address",
    [
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:8.8.8.8",
        "64:ff9b::808:808",
        "64:ff9b:1::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "2001::1",
        "2002:0808:0808::1",
    ],
)
def test_restricted_ipv6(address):

    with pytest.raises(IPValidationError):

        validate_public_ip(address)


# 4. Invalid addresses - 3 tests

@pytest.mark.parametrize(
    "address",
    [
        "",
        "not-an-ip",
        "fe80::1%en0",
    ],
)
def test_invalid_addresses(address):

    with pytest.raises(IPValidationError):

        validate_public_ip(address)


# 5. Address collection validation - 3 tests

def test_duplicate_addresses_removed():

    result = validate_public_addresses(
        [
            "8.8.8.8",
            "8.8.8.8",
            "1.1.1.1",
        ]
    )

    assert result == (
        "8.8.8.8",
        "1.1.1.1",
    )


def test_mixed_addresses_rejected():

    with pytest.raises(IPValidationError):

        validate_public_addresses(
            [
                "8.8.8.8",
                "10.0.0.1",
            ]
        )


def test_empty_addresses_rejected():

    with pytest.raises(IPValidationError):

        validate_public_addresses([])
