from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest.mock import Mock

import dns.exception
import dns.resolver
import pytest

from app.security.dns_resolver import (
    DNSResolutionError,
    resolve_public_destination,
)

from app.security.url_validator import (
    URLValidationError,
)


URL = "https://example.com"


class FakeAnswer:

    def __init__(self, addresses):

        self.records = [
            SimpleNamespace(address=address)
            for address in addresses
        ]

        self.rrset = (
            self.records
            if self.records
            else None
        )

    def __iter__(self):

        return iter(self.records)


def mock_resolver(ipv4=None, ipv6=None):

    resolver = Mock()

    def resolve(name, record_type, **kwargs):

        records = (
            ipv4
            if record_type == "A"
            else ipv6
        )

        if isinstance(records, Exception):

            raise records

        return FakeAnswer(records or [])

    resolver.resolve.side_effect = resolve

    return resolver


# 1. Successful resolution - 5 tests

@pytest.mark.parametrize(
    "ipv4,ipv6,expected",
    [
        (
            ["8.8.8.8"],
            [],
            ("8.8.8.8",),
        ),
        (
            [],
            ["2606:4700::1111"],
            ("2606:4700::1111",),
        ),
        (
            ["8.8.8.8"],
            ["2606:4700::1111"],
            ("8.8.8.8", "2606:4700::1111"),
        ),
        (
            ["8.8.8.8", "8.8.8.8"],
            [],
            ("8.8.8.8",),
        ),
        (
            ["8.8.8.8", "1.1.1.1"],
            [],
            ("8.8.8.8", "1.1.1.1"),
        ),
    ],
)
def test_successful_resolution(
    ipv4,
    ipv6,
    expected,
):

    result = resolve_public_destination(
        URL,
        resolver=mock_resolver(ipv4, ipv6),
    )

    assert result.addresses == expected

    assert result.hostname == "example.com"

    assert result.port == 443


# 2. Restricted DNS responses - 5 tests

@pytest.mark.parametrize(
    "ipv4,ipv6",
    [
        (["127.0.0.1"], []),
        (["169.254.169.254"], []),
        (["8.8.8.8", "10.0.0.1"], []),
        (["8.8.8.8"], ["::1"]),
        ([], ["::ffff:8.8.8.8"]),
    ],
)
def test_restricted_dns_responses(ipv4, ipv6):

    with pytest.raises(DNSResolutionError):

        resolve_public_destination(
            URL,
            resolver=mock_resolver(ipv4, ipv6),
        )


# 3. DNS failure handling - 5 tests

@pytest.mark.parametrize(
    "ipv4,ipv6",
    [
        ([], []),
        (dns.resolver.NXDOMAIN(), []),
        (dns.exception.Timeout(), []),
        (dns.resolver.NoNameservers(), []),
        (["8.8.8.8"], dns.exception.Timeout()),
    ],
)
def test_dns_failures(ipv4, ipv6):

    with pytest.raises(DNSResolutionError):

        resolve_public_destination(
            URL,
            resolver=mock_resolver(ipv4, ipv6),
        )


# 4. Security guardrails - 5 tests

def test_invalid_url_never_resolves():

    resolver = mock_resolver(["8.8.8.8"])

    with pytest.raises(URLValidationError):

        resolve_public_destination(
            "https://localhost",
            resolver=resolver,
        )

    resolver.resolve.assert_not_called()


def test_absolute_dns_name():

    resolver = mock_resolver(["8.8.8.8"])

    resolve_public_destination(
        URL,
        resolver=resolver,
    )

    for call in resolver.resolve.call_args_list:

        assert call.args[0] == "example.com."

        assert call.kwargs["search"] is False


def test_dns_timeout_budget():

    resolver = mock_resolver(["8.8.8.8"])

    resolve_public_destination(
        URL,
        resolver=resolver,
    )

    calls = resolver.resolve.call_args_list

    assert len(calls) == 2

    first = calls[0].kwargs["lifetime"]

    second = calls[1].kwargs["lifetime"]

    assert 0 < second <= first <= 5.0


def test_excessive_dns_addresses():

    resolver = mock_resolver(
        ["8.8.8.8"] * 33
    )

    with pytest.raises(DNSResolutionError):

        resolve_public_destination(
            URL,
            resolver=resolver,
        )


def test_resolved_destination_immutable():

    result = resolve_public_destination(
        URL,
        resolver=mock_resolver(["8.8.8.8"]),
    )

    with pytest.raises(FrozenInstanceError):

        result.hostname = "localhost"
