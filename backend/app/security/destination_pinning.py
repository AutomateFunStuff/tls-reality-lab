import ipaddress

from dataclasses import dataclass

from app.security.url_validator import (
    validate_hostname,
)

from app.security.ip_validator import (
    validate_public_ip,
    validate_public_addresses,
)

from app.security.dns_resolver import (
    ResolvedDestination,
    resolve_public_destination,
)


class DestinationPinningError(ValueError):
    """Raised when destination pinning fails."""


@dataclass(frozen=True, slots=True)
class PinnedDestination:

    hostname: str

    ip_address: str

    port: int = 443

    def __post_init__(self):

        hostname = validate_hostname(
            self.hostname
        )

        address = validate_public_ip(
            self.ip_address
        )

        if self.port != 443:

            raise DestinationPinningError(
                "Only TCP port 443 is allowed."
            )

        if hostname != self.hostname:

            raise DestinationPinningError(
                "Hostname must be normalized."
            )

        if address != self.ip_address:

            raise DestinationPinningError(
                "IP address must be normalized."
            )

    @property
    def address_family(self) -> str:

        address = ipaddress.ip_address(
            self.ip_address
        )

        return (
            "IPv4"
            if address.version == 4
            else "IPv6"
        )

    @property
    def connect_address(self) -> str:

        address = validate_public_ip(
            self.ip_address
        )

        if self.port != 443:

            raise DestinationPinningError(
                "Invalid destination port."
            )

        if ipaddress.ip_address(address).version == 6:

            return f"[{address}]:{self.port}"

        return f"{address}:{self.port}"

    @property
    def server_name(self) -> str:

        return validate_hostname(
            self.hostname
        )


def pin_resolved_destination(
    destination: ResolvedDestination,
    *,
    preferred_family: str = "IPv4",
) -> PinnedDestination:

    if not isinstance(
        destination,
        ResolvedDestination,
    ):

        raise DestinationPinningError(
            "A resolved destination is required."
        )

    if preferred_family not in (
        "IPv4",
        "IPv6",
    ):

        raise DestinationPinningError(
            "Invalid address family."
        )

    if destination.port != 443:

        raise DestinationPinningError(
            "Only TCP port 443 is allowed."
        )

    hostname = validate_hostname(
        destination.hostname
    )

    addresses = validate_public_addresses(
        destination.addresses
    )

    preferred_version = (
        4 if preferred_family == "IPv4" else 6
    )

    selected_address = next(
        (
            address
            for address in addresses
            if ipaddress.ip_address(
                address
            ).version == preferred_version
        ),
        addresses[0],
    )

    return PinnedDestination(
        hostname=hostname,
        ip_address=selected_address,
        port=destination.port,
    )


def prepare_destination(
    raw_url: str,
    *,
    preferred_family: str = "IPv4",
    resolver=None,
) -> PinnedDestination:

    resolved = resolve_public_destination(
        raw_url,
        resolver=resolver,
    )

    return pin_resolved_destination(
        resolved,
        preferred_family=preferred_family,
    )


def build_connection_arguments(
    destination: PinnedDestination,
) -> tuple[str, ...]:

    if not isinstance(
        destination,
        PinnedDestination,
    ):

        raise DestinationPinningError(
            "A pinned destination is required."
        )

    return (
        "-connect",
        destination.connect_address,
        "-servername",
        destination.server_name,
        "-verify_hostname",
        destination.server_name,
    )
