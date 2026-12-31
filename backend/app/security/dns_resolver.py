import time

from dataclasses import dataclass

import dns.exception
import dns.resolver

from app.security.url_validator import (
    validate_url,
)

from app.security.ip_validator import (
    IPValidationError,
    validate_public_addresses,
)


DNS_TIMEOUT_SECONDS = 5.0

MAX_DNS_ADDRESSES = 32


class DNSResolutionError(ValueError):
    """Raised when DNS resolution cannot be trusted."""


@dataclass(frozen=True, slots=True)
class ResolvedDestination:

    hostname: str

    port: int

    addresses: tuple[str, ...]


def create_resolver() -> dns.resolver.Resolver:

    resolver = dns.resolver.Resolver(
        configure=True
    )

    resolver.timeout = 2.0

    resolver.lifetime = DNS_TIMEOUT_SECONDS

    resolver.cache = None

    return resolver


def resolve_public_destination(
    raw_url: str,
    *,
    resolver=None,
) -> ResolvedDestination:

    target = validate_url(raw_url)

    active_resolver = (
        resolver
        if resolver is not None
        else create_resolver()
    )

    deadline = (
        time.monotonic()
        + DNS_TIMEOUT_SECONDS
    )

    addresses: list[str] = []

    # Use an absolute DNS name to prevent
    # local DNS search suffix expansion.

    dns_name = f"{target.hostname}."

    for record_type in ("A", "AAAA"):

        remaining = (
            deadline - time.monotonic()
        )

        if remaining <= 0:

            raise DNSResolutionError(
                "DNS resolution timed out."
            )

        try:

            answer = active_resolver.resolve(

                dns_name,

                record_type,

                lifetime=remaining,

                search=False,

                raise_on_no_answer=False,

            )

            if answer.rrset is None:

                continue

            for record in answer:

                addresses.append(record.address)

                if len(addresses) > MAX_DNS_ADDRESSES:

                    raise DNSResolutionError(
                        "Too many DNS addresses."
                    )

        except dns.resolver.NXDOMAIN:

            raise DNSResolutionError(
                "Hostname does not exist."
            ) from None

        except dns.resolver.NoAnswer:

            continue

        except dns.exception.Timeout:

            raise DNSResolutionError(
                "DNS resolution timed out."
            ) from None

        except dns.exception.DNSException:

            raise DNSResolutionError(
                "DNS resolution failed."
            ) from None

    if time.monotonic() > deadline:

        raise DNSResolutionError(
            "DNS resolution timed out."
        )

    if not addresses:

        raise DNSResolutionError(
            "No DNS addresses returned."
        )

    try:

        validated = validate_public_addresses(
            addresses
        )

    except IPValidationError:

        raise DNSResolutionError(
            "DNS returned a restricted address."
        ) from None

    return ResolvedDestination(

        hostname=target.hostname,

        port=target.port,

        addresses=validated,

    )
