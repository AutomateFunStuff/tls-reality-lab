import re
from dataclasses import dataclass

from app.services.openssl_executor import (
    OpenSSLOperation,
    execute_openssl,
)


class OpenSSLCipherError(ValueError):
    """Raised when cipher metadata cannot be parsed."""


CIPHER_PATTERN = re.compile(
    r"^(?P<name>[A-Za-z0-9_-]+)\s+"
    r"(?P<protocol>SSLv3|TLSv1(?:\.[0-3])?)\s+"
    r"Kx=(?P<kx>\S+)\s+"
    r"Au=(?P<auth>\S+)\s+"
    r"Enc=(?P<enc>[A-Za-z0-9_/-]+)"
    r"\((?P<bits>[0-9]+)\)\s+"
    r"Mac=(?P<mac>\S+)$"
)

MAX_CIPHER_COUNT = 1024


@dataclass(frozen=True, slots=True)
class OpenSSLCipherInfo:
    name: str
    protocol_label: str
    key_exchange: str
    authentication: str
    encryption: str
    encryption_bits: int
    mac: str
    is_aead: bool
    forward_secrecy: str
    quantum_key_establishment: str


@dataclass(frozen=True, slots=True)
class OpenSSLCipherInventory:
    ciphers: tuple[OpenSSLCipherInfo, ...]

    @property
    def total(self) -> int:
        return len(self.ciphers)

    @property
    def tls13_ciphers(self) -> tuple[OpenSSLCipherInfo, ...]:
        return tuple(
            cipher for cipher in self.ciphers
            if cipher.protocol_label == "TLSv1.3"
        )

    @property
    def pre_tls13_ciphers(self) -> tuple[OpenSSLCipherInfo, ...]:
        return tuple(
            cipher for cipher in self.ciphers
            if cipher.protocol_label != "TLSv1.3"
        )

    @property
    def aead_count(self) -> int:
        return sum(
            cipher.is_aead
            for cipher in self.ciphers
        )

    @property
    def protocol_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}

        for cipher in self.ciphers:
            label = cipher.protocol_label
            counts[label] = counts.get(label, 0) + 1

        return counts


def classify_forward_secrecy(
    name: str,
    protocol: str,
    key_exchange: str,
) -> str:

    if protocol == "TLSv1.3":
        return "NEGOTIATION_DEPENDENT"

    if (
        name.startswith("ECDHE-")
        and key_exchange == "ECDH"
    ):
        return "EPHEMERAL_KEY_EXCHANGE"

    if (
        name.startswith("DHE-")
        and key_exchange == "DH"
    ):
        return "EPHEMERAL_KEY_EXCHANGE"

    if key_exchange == "RSA":
        return "NOT_PROVIDED"

    return "UNKNOWN"


def classify_quantum_key_establishment(
    protocol: str,
    key_exchange: str,
) -> str:

    if protocol == "TLSv1.3":
        return "NEGOTIATION_DEPENDENT"

    if key_exchange in ("RSA", "DH", "ECDH"):
        return "CLASSICAL"

    return "UNKNOWN"


def parse_cipher_line(line: str) -> OpenSSLCipherInfo:

    if not isinstance(line, str):
        raise OpenSSLCipherError(
            "Invalid cipher metadata."
        )

    match = CIPHER_PATTERN.fullmatch(line.strip())

    if match is None:
        raise OpenSSLCipherError(
            "Unsupported cipher metadata format."
        )

    name = match.group("name")
    protocol = match.group("protocol")
    key_exchange = match.group("kx")
    authentication = match.group("auth")
    encryption = match.group("enc")
    bits = int(match.group("bits"))
    mac = match.group("mac")

    if not 0 <= bits <= 4096:
        raise OpenSSLCipherError(
            "Invalid encryption key size."
        )

    if protocol == "TLSv1.3":
        if (
            key_exchange != "any"
            or authentication != "any"
            or mac != "AEAD"
        ):
            raise OpenSSLCipherError(
                "Inconsistent TLS 1.3 cipher metadata."
            )

    return OpenSSLCipherInfo(
        name=name,
        protocol_label=protocol,
        key_exchange=key_exchange,
        authentication=authentication,
        encryption=encryption,
        encryption_bits=bits,
        mac=mac,
        is_aead=(mac == "AEAD"),
        forward_secrecy=classify_forward_secrecy(
            name,
            protocol,
            key_exchange,
        ),
        quantum_key_establishment=(
            classify_quantum_key_establishment(
                protocol,
                key_exchange,
            )
        ),
    )


def parse_openssl_ciphers(
    output: str,
) -> OpenSSLCipherInventory:

    if not isinstance(output, str) or not output.strip():
        raise OpenSSLCipherError(
            "No cipher metadata available."
        )

    if len(output) > 262144:
        raise OpenSSLCipherError(
            "Cipher output exceeds allowed size."
        )

    lines = [
        line.strip()
        for line in output.splitlines()
        if line.strip()
    ]

    if len(lines) > MAX_CIPHER_COUNT:
        raise OpenSSLCipherError(
            "Too many cipher entries."
        )

    ciphers: dict[str, OpenSSLCipherInfo] = {}

    for line in lines:
        cipher = parse_cipher_line(line)
        existing = ciphers.get(cipher.name)

        if existing is not None and existing != cipher:
            raise OpenSSLCipherError(
                "Conflicting cipher metadata."
            )

        ciphers[cipher.name] = cipher

    return OpenSSLCipherInventory(
        ciphers=tuple(ciphers.values()),
    )


def detect_openssl_ciphers(
    *,
    binary: str | None = None,
) -> OpenSSLCipherInventory:

    result = execute_openssl(
        OpenSSLOperation.TLS_CIPHERS,
        binary=binary,
    )

    return parse_openssl_ciphers(result.output)
