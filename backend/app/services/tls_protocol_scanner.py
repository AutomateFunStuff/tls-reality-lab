import time

from dataclasses import dataclass

from app.security.destination_pinning import (
    prepare_destination,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    execute_tls_probe,
)

from app.services.tls_probe_parser import (
    HandshakeOutcome,
    TLSHandshakeMetadata,
    parse_tls_probe,
)


# ==========================================
# 1. Scanner Policy
# ==========================================

SCAN_TIMEOUT_SECONDS = 60

SCAN_PROTOCOLS = (
    TLSProtocol.TLS12,
    TLSProtocol.TLS13,
)


# ==========================================
# 2. Protocol Intelligence Report
# ==========================================

@dataclass(frozen=True, slots=True)
class TLSProtocolScanReport:

    hostname: str

    ip_address: str

    address_family: str

    port: int

    results: tuple[TLSHandshakeMetadata, ...]

    duration_seconds: float

    source: str = "LIVE_TLS_PROBE"

    @property
    def negotiated_protocols(self) -> tuple[str, ...]:

        return tuple(
            result.requested_protocol
            for result in self.results
            if result.negotiation_confirmed
        )

    @property
    def rejected_protocols(self) -> tuple[str, ...]:

        return tuple(
            result.requested_protocol
            for result in self.results
            if result.outcome is (
                HandshakeOutcome.PROTOCOL_REJECTED
            )
        )

    @property
    def inconclusive_protocols(self) -> tuple[str, ...]:

        return tuple(
            result.requested_protocol
            for result in self.results
            if result.outcome not in (
                HandshakeOutcome.NEGOTIATED,
                HandshakeOutcome.PROTOCOL_REJECTED,
            )
        )

    @property
    def tls12_negotiated(self) -> bool:

        return "TLSv1.2" in self.negotiated_protocols

    @property
    def tls13_negotiated(self) -> bool:

        return "TLSv1.3" in self.negotiated_protocols

    @property
    def status(self) -> str:

        conclusive_count = (
            len(self.negotiated_protocols)
            + len(self.rejected_protocols)
        )

        if conclusive_count == len(SCAN_PROTOCOLS):

            return "COMPLETE"

        if conclusive_count > 0:

            return "PARTIAL"

        return "INCONCLUSIVE"

    def to_dict(self) -> dict:

        return {
            "source": self.source,
            "status": self.status,
            "destination": {
                "hostname": self.hostname,
                "ip_address": self.ip_address,
                "address_family": self.address_family,
                "port": self.port,
            },
            "summary": {
                "tested_protocols": len(self.results),
                "negotiated_protocols": list(
                    self.negotiated_protocols
                ),
                "rejected_protocols": list(
                    self.rejected_protocols
                ),
                "inconclusive_protocols": list(
                    self.inconclusive_protocols
                ),
                "tls12_negotiated": self.tls12_negotiated,
                "tls13_negotiated": self.tls13_negotiated,
            },
            "results": [
                result.to_dict()
                for result in self.results
            ],
            "duration_seconds": self.duration_seconds,
            "limitations": [
                "Results apply to the selected IP and SNI.",
                "Only TLS 1.2 and TLS 1.3 are assessed.",
                "One probe is attempted per protocol.",
                "A failed probe does not prove lack of support.",
                "Certificate verification is required.",
                "Cipher and group inventories are not exhaustive.",
                "Results reflect observations at scan time.",
            ],
        }


# ==========================================
# 3. Unified Protocol Scanner
# ==========================================

def scan_tls_protocols(
    raw_url: str,
    *,
    preferred_family: str = "IPv4",
    binary: str | None = None,
    ca_bundle: str | None = None,
    resolver=None,
) -> TLSProtocolScanReport:

    started = time.monotonic()

    deadline = started + SCAN_TIMEOUT_SECONDS

    # Resolve and validate the destination once.
    destination = prepare_destination(
        raw_url,
        preferred_family=preferred_family,
        resolver=resolver,
    )

    results: list[TLSHandshakeMetadata] = []

    for protocol in SCAN_PROTOCOLS:

        # Admission deadline: do not start another
        # probe after the scan deadline has expired.
        if time.monotonic() >= deadline:

            results.append(
                TLSHandshakeMetadata(
                    requested_protocol=protocol.value,
                    outcome=HandshakeOutcome.TIMEOUT,
                    reason_code="SCAN_DEADLINE_EXCEEDED",
                )
            )

            continue

        probe = execute_tls_probe(
            destination,
            protocol,
            binary=binary,
            ca_bundle=ca_bundle,
        )

        metadata = parse_tls_probe(probe)

        # Do not retain the raw diagnostic object.
        del probe

        results.append(metadata)

    return TLSProtocolScanReport(
        hostname=destination.hostname,
        ip_address=destination.ip_address,
        address_family=destination.address_family,
        port=destination.port,
        results=tuple(results),
        duration_seconds=time.monotonic() - started,
    )
