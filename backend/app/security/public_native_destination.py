"""Offline destination policy for the future public native TLS probe.

The application must obtain ResolvedDestination from its own trusted resolver.
These types validate values, not DNS provenance or network authorization.
This module never resolves DNS, opens sockets, or launches processes.
"""

import ipaddress

from app.security.destination_pinning import (
    PinnedDestination,
    pin_resolved_destination,
)
from app.security.dns_resolver import (
    MAX_DNS_ADDRESSES,
    ResolvedDestination,
)
from app.security.ip_validator import validate_public_ip
from app.security.url_validator import validate_hostname


PUBLIC_NATIVE_PORT = 443

# Conservative additional exclusions for special-purpose infrastructure.
# These supplement (not replace) the existing public IP validator.
# Keep this policy in sync with the future native C address checks.
ADDITIONAL_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(prefix)
    for prefix in (
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.175.48.0/24",
        "2001::/23",
        "2620:4f:8000::/48",
    )
)


class PublicNativeDestinationError(ValueError):
    """Sanitized destination policy rejection."""


def validate_public_native_hostname(hostname: str) -> str:
    if type(hostname) is not str:
        raise PublicNativeDestinationError("INVALID_HOSTNAME")
    try:
        normalized = validate_hostname(hostname)
    except ValueError:
        raise PublicNativeDestinationError("INVALID_HOSTNAME") from None
    if normalized != hostname:
        raise PublicNativeDestinationError("NONCANONICAL_HOSTNAME")
    return normalized


def validate_public_native_ip(value: str) -> str:
    if type(value) is not str:
        raise PublicNativeDestinationError("INVALID_IP_ADDRESS")
    try:
        normalized = validate_public_ip(value)
        address = ipaddress.ip_address(normalized)
    except ValueError:
        raise PublicNativeDestinationError("RESTRICTED_IP_ADDRESS") from None
    if normalized != value:
        raise PublicNativeDestinationError("NONCANONICAL_IP_ADDRESS")
    if any(address in network for network in ADDITIONAL_BLOCKED_NETWORKS):
        raise PublicNativeDestinationError("RESTRICTED_IP_ADDRESS")
    return normalized


def validate_public_native_port(port: int) -> None:
    if type(port) is not int or port != PUBLIC_NATIVE_PORT:
        raise PublicNativeDestinationError("INVALID_PORT")


def validate_public_native_destination(
    destination: PinnedDestination,
) -> PinnedDestination:
    """Revalidate an existing pin at the native execution boundary."""
    if type(destination) is not PinnedDestination:
        raise PublicNativeDestinationError("PINNED_DESTINATION_REQUIRED")

    try:
        hostname = destination.hostname
        address = destination.ip_address
        port = destination.port
    except AttributeError:
        raise PublicNativeDestinationError("INVALID_PINNED_DESTINATION") from None

    validate_public_native_port(port)
    hostname = validate_public_native_hostname(hostname)
    address = validate_public_native_ip(address)

    # Return a fresh immutable value rather than trusting an existing instance.
    try:
        return PinnedDestination(hostname=hostname, ip_address=address, port=port)
    except ValueError:
        raise PublicNativeDestinationError("INVALID_PINNED_DESTINATION") from None


def pin_public_native_destination(
    resolved: ResolvedDestination,
    *,
    preferred_family: str = "IPv4",
) -> PinnedDestination:
    """Validate every DNS answer before selecting one existing numeric IP."""
    if type(resolved) is not ResolvedDestination:
        raise PublicNativeDestinationError("RESOLVED_DESTINATION_REQUIRED")
    if type(preferred_family) is not str or preferred_family not in ("IPv4", "IPv6"):
        raise PublicNativeDestinationError("INVALID_ADDRESS_FAMILY")

    try:
        hostname = resolved.hostname
        port = resolved.port
        addresses = resolved.addresses
    except AttributeError:
        raise PublicNativeDestinationError("INVALID_RESOLVED_DESTINATION") from None

    validate_public_native_port(port)
    hostname = validate_public_native_hostname(hostname)

    if type(addresses) is not tuple or not 1 <= len(addresses) <= MAX_DNS_ADDRESSES:
        raise PublicNativeDestinationError("INVALID_DNS_ANSWER_SET")

    # Reject mixed public/restricted answers even if a public IP is preferred.
    checked = tuple(validate_public_native_ip(address) for address in addresses)

    try:
        pinned = pin_resolved_destination(
            ResolvedDestination(hostname=hostname, port=port, addresses=checked),
            preferred_family=preferred_family,
        )
    except ValueError:
        raise PublicNativeDestinationError("DESTINATION_PINNING_FAILED") from None

    return validate_public_native_destination(pinned)


def build_public_native_destination_arguments(
    destination: PinnedDestination,
) -> tuple[str, str]:
    """Future native CLI contract: bare numeric IP, canonical DNS hostname.

    TCP port 443 is fixed by the future native client; never pass a port flag.
    The hostname is for SNI and certificate verification, not DNS resolution.
    This returns arguments only, not a command or executable.
    """
    pinned = validate_public_native_destination(destination)
    return (pinned.ip_address, pinned.hostname)
