import re

from dataclasses import dataclass, asdict
from enum import Enum

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
)


MAX_DIAGNOSTIC_BYTES = 65536


# ==========================================
# 1. Outcome Classification
# ==========================================

class HandshakeOutcome(str, Enum):

    NEGOTIATED = "NEGOTIATED"

    PROTOCOL_REJECTED = "PROTOCOL_REJECTED"

    CERTIFICATE_ERROR = "CERTIFICATE_ERROR"

    CONNECTION_ERROR = "CONNECTION_ERROR"

    TIMEOUT = "TIMEOUT"

    OUTPUT_LIMIT = "OUTPUT_LIMIT"

    EXECUTION_FAILED = "EXECUTION_FAILED"

    INCONCLUSIVE = "INCONCLUSIVE"


class CertificateVerification(str, Enum):

    VERIFIED = "VERIFIED"

    FAILED = "FAILED"

    UNKNOWN = "UNKNOWN"


# ==========================================
# 2. Structured Metadata
# ==========================================

@dataclass(frozen=True, slots=True)
class TLSHandshakeMetadata:

    requested_protocol: str

    outcome: HandshakeOutcome

    negotiated_protocol: str | None = None

    cipher_suite: str | None = None

    key_exchange_group: str | None = None

    signature_type: str | None = None

    authentication_hash: str | None = None

    certificate_verification: CertificateVerification = (
        CertificateVerification.UNKNOWN
    )

    duration_seconds: float | None = None

    reason_code: str | None = None

    @property
    def negotiation_confirmed(self) -> bool:

        return self.outcome is (
            HandshakeOutcome.NEGOTIATED
        )

    def to_dict(self) -> dict:

        result = asdict(self)

        result["negotiation_confirmed"] = (
            self.negotiation_confirmed
        )

        return result


# ==========================================
# 3. Approved Metadata Fields
# ==========================================

FIELD_NAMES = {
    "Protocol version": "protocol",
    "Ciphersuite": "cipher",
    "Hash used": "hash",
    "Signature type": "signature",
    "Verification": "verification",
    "Negotiated TLS1.3 group": "group",
    "Negotiated TLS1.2 group": "group",
}


ALGORITHM_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_+./-]{0,127}$"
)


TEMP_KEY_PATTERN = re.compile(
    r"^(?:(?:ECDH|DH), )?"
    r"(?P<group>[A-Za-z0-9_-]{1,128}), "
    r"[0-9]{1,5} bits$"
)


# ==========================================
# 4. Diagnostic Classification
# ==========================================

CERTIFICATE_ERROR_PATTERN = re.compile(
    r"(?:"
    r"certificate verify failed"
    r"|verify error:num=[0-9]+:"
    r"|^Verification error:"
    r")",
    re.IGNORECASE | re.MULTILINE,
)


PROTOCOL_ERROR_PATTERN = re.compile(
    r"(?:"
    r"tlsv1 alert protocol version"
    r"|sslv3 alert protocol version"
    r")",
    re.IGNORECASE,
)


CONNECTION_ERROR_PATTERN = re.compile(
    r"(?:"
    r"Connection refused"
    r"|Network is unreachable"
    r"|No route to host"
    r")",
    re.IGNORECASE,
)


def classify_failure(
    text: str,
) -> tuple[
    HandshakeOutcome,
    CertificateVerification,
    str,
]:

    if CERTIFICATE_ERROR_PATTERN.search(text):

        return (
            HandshakeOutcome.CERTIFICATE_ERROR,
            CertificateVerification.FAILED,
            "CERTIFICATE_VERIFICATION_FAILED",
        )

    if PROTOCOL_ERROR_PATTERN.search(text):

        return (
            HandshakeOutcome.PROTOCOL_REJECTED,
            CertificateVerification.UNKNOWN,
            "PROTOCOL_VERSION_ALERT",
        )

    if CONNECTION_ERROR_PATTERN.search(text):

        return (
            HandshakeOutcome.CONNECTION_ERROR,
            CertificateVerification.UNKNOWN,
            "TRANSPORT_CONNECTION_FAILED",
        )

    return (
        HandshakeOutcome.INCONCLUSIVE,
        CertificateVerification.UNKNOWN,
        "HANDSHAKE_NOT_CONFIRMED",
    )


# ==========================================
# 5. Strict Metadata Extraction
# ==========================================

def extract_metadata(
    text: str,
) -> tuple[dict[str, str], bool]:

    fields: dict[str, str] = {}

    for raw_line in text.splitlines():

        line = raw_line.strip()

        label, separator, value = line.partition(": ")

        if not separator:

            continue

        if label in ("Server Temp Key", "Peer Temp Key"):

            match = TEMP_KEY_PATTERN.fullmatch(value)

            if not match:

                continue

            field_name = "group"

            value = match.group("group")

        elif label in FIELD_NAMES:

            field_name = FIELD_NAMES[label]

        else:

            continue

        if field_name == "verification":

            if value != "OK":

                return {}, False

        elif not ALGORITHM_PATTERN.fullmatch(value):

            return {}, False

        if (
            field_name in fields
            and fields[field_name] != value
        ):

            return {}, False

        fields[field_name] = value

    return fields, True


# ==========================================
# 6. Unified Handshake Parser
# ==========================================

def parse_tls_probe(
    result: TLSProbeResult,
) -> TLSHandshakeMetadata:

    if not isinstance(result, TLSProbeResult):

        raise TypeError("Invalid TLS probe result.")

    if not isinstance(result.protocol, TLSProtocol):

        raise TypeError("Invalid requested protocol.")

    base = {
        "requested_protocol": result.protocol.value,
        "duration_seconds": result.duration_seconds,
    }

    execution_failures = {
        TLSProbeStatus.TIMEOUT:
            HandshakeOutcome.TIMEOUT,

        TLSProbeStatus.OUTPUT_LIMIT:
            HandshakeOutcome.OUTPUT_LIMIT,

        TLSProbeStatus.EXECUTION_FAILED:
            HandshakeOutcome.EXECUTION_FAILED,
    }

    if result.status in execution_failures:

        outcome = execution_failures[result.status]

        return TLSHandshakeMetadata(
            **base,
            outcome=outcome,
            reason_code=outcome.value,
        )

    raw = result.diagnostic_output

    if (
        not isinstance(raw, bytes)
        or not raw
        or len(raw) > MAX_DIAGNOSTIC_BYTES
    ):

        return TLSHandshakeMetadata(
            **base,
            outcome=HandshakeOutcome.INCONCLUSIVE,
            reason_code="INVALID_DIAGNOSTIC_OUTPUT",
        )

    try:

        text = raw.decode("utf-8", errors="strict")

    except UnicodeDecodeError:

        return TLSHandshakeMetadata(
            **base,
            outcome=HandshakeOutcome.INCONCLUSIVE,
            reason_code="INVALID_DIAGNOSTIC_ENCODING",
        )

    if any(
        ord(char) < 32
        and char not in "\n\r\t"
        or ord(char) == 127
        for char in text
    ):

        return TLSHandshakeMetadata(
            **base,
            outcome=HandshakeOutcome.INCONCLUSIVE,
            reason_code="INVALID_DIAGNOSTIC_CHARACTERS",
        )

    failure, verification, reason = classify_failure(
        text
    )

    if failure is HandshakeOutcome.CERTIFICATE_ERROR:

        return TLSHandshakeMetadata(
            **base,
            outcome=failure,
            certificate_verification=verification,
            reason_code=reason,
        )

    if (
        result.status is not TLSProbeStatus.COMPLETED
        or result.returncode != 0
    ):

        return TLSHandshakeMetadata(
            **base,
            outcome=failure,
            certificate_verification=verification,
            reason_code=reason,
        )

    if failure is not HandshakeOutcome.INCONCLUSIVE:

        return TLSHandshakeMetadata(
            **base,
            outcome=HandshakeOutcome.INCONCLUSIVE,
            reason_code="CONFLICTING_EXECUTION_EVIDENCE",
        )

    fields, valid = extract_metadata(text)

    if not valid:

        return TLSHandshakeMetadata(
            **base,
            outcome=HandshakeOutcome.INCONCLUSIVE,
            reason_code="CONFLICTING_OR_INVALID_METADATA",
        )

    connection_established = any(
        line.strip() == "CONNECTION ESTABLISHED"
        for line in text.splitlines()
    )

    if (
        not connection_established
        or fields.get("protocol") != result.protocol.value
        or not fields.get("cipher")
        or fields.get("cipher", "").upper()
            in {"NONE", "NULL", "0000", "(NONE)"}
        or fields.get("verification") != "OK"
    ):

        return TLSHandshakeMetadata(
            **base,
            outcome=HandshakeOutcome.INCONCLUSIVE,
            reason_code="INSUFFICIENT_HANDSHAKE_EVIDENCE",
        )

    return TLSHandshakeMetadata(
        **base,
        outcome=HandshakeOutcome.NEGOTIATED,
        negotiated_protocol=fields["protocol"],
        cipher_suite=fields["cipher"],
        key_exchange_group=fields.get("group"),
        signature_type=fields.get("signature"),
        authentication_hash=fields.get("hash"),
        certificate_verification=(
            CertificateVerification.VERIFIED
        ),
    )
