import ipaddress

from collections.abc import Iterable


class IPValidationError(ValueError):
    """Raised when an IP address violates security policy."""


BLOCKED_IPV4_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)


BLOCKED_IPV6_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "::/96",
        "::ffff:0:0/96",
        "::ffff:0:0:0/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/32",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
)


PUBLIC_IPV6_RANGE = ipaddress.ip_network(
    "2000::/3"
)


def validate_public_ip(value: str) -> str:

    if not isinstance(value, str):

        raise IPValidationError(
            "Invalid IP address."
        )

    if not value or "%" in value:

        raise IPValidationError(
            "Invalid or scoped IP address."
        )

    try:

        address = ipaddress.ip_address(value)

    except ValueError:

        raise IPValidationError(
            "Invalid IP address."
        ) from None

    if isinstance(address, ipaddress.IPv4Address):

        blocked_networks = BLOCKED_IPV4_NETWORKS

    else:

        blocked_networks = BLOCKED_IPV6_NETWORKS

        if address.ipv4_mapped is not None:

            raise IPValidationError(
                "IPv4-mapped IPv6 is not allowed."
            )

        if address not in PUBLIC_IPV6_RANGE:

            raise IPValidationError(
                "IPv6 address is outside allowed range."
            )

    if any(
        address in network
        for network in blocked_networks
    ):

        raise IPValidationError(
            "Restricted IP address."
        )

    if (
        not address.is_global
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):

        raise IPValidationError(
            "Non-public IP address."
        )

    return str(address)


def is_public_ip(value: str) -> bool:

    try:

        validate_public_ip(value)

    except IPValidationError:

        return False

    return True


def validate_public_addresses(
    addresses: Iterable[str],
) -> tuple[str, ...]:

    if isinstance(addresses, (str, bytes)):

        raise IPValidationError(
            "An address collection is required."
        )

    validated = []

    for address in addresses:

        normalized = validate_public_ip(address)

        if normalized not in validated:

            validated.append(normalized)

    if not validated:

        raise IPValidationError(
            "No eligible IP addresses."
        )

    return tuple(validated)
