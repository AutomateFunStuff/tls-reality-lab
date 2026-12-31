from dataclasses import dataclass
from enum import Enum

from app.services.tls_cipher_policy import (
    validate_cipher,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeResult,
)

from app.services.tls_probe_parser import (
    HandshakeOutcome,
    CertificateVerification,
    parse_tls_probe,
)


class CipherIntelligenceError(ValueError):
    pass


# ==========================================
# 1. Cipher Negotiation Outcomes
# ==========================================

class CipherOutcome(str, Enum):

    NEGOTIATED = "NEGOTIATED"

    CIPHER_MISMATCH = "CIPHER_MISMATCH"

    PROTOCOL_MISMATCH = "PROTOCOL_MISMATCH"

    PROTOCOL_REJECTED = "PROTOCOL_REJECTED"

    CERTIFICATE_ERROR = "CERTIFICATE_ERROR"

    CONNECTION_ERROR = "CONNECTION_ERROR"

    TIMEOUT = "TIMEOUT"

    OUTPUT_LIMIT = "OUTPUT_LIMIT"

    EXECUTION_FAILED = "EXECUTION_FAILED"

    INCONCLUSIVE = "INCONCLUSIVE"

    NOT_TESTED = "NOT_TESTED"


# ==========================================
# 2. Forward Secrecy Classification
# ==========================================

class ForwardSecrecy(str, Enum):

    EPHEMERAL_KEY_EXCHANGE = (
        "EPHEMERAL_KEY_EXCHANGE"
    )

    NOT_PROVIDED = "NOT_PROVIDED"

    NEGOTIATION_DEPENDENT = (
        "NEGOTIATION_DEPENDENT"
    )

    UNKNOWN = "UNKNOWN"


# ==========================================
# 3. Sanitized Cipher Finding
# ==========================================

@dataclass(frozen=True, slots=True)
class CipherFinding:

    requested_protocol: str

    requested_cipher: str

    security_profile: str

    outcome: CipherOutcome

    negotiated_protocol: str | None = None

    negotiated_cipher: str | None = None

    certificate_verification: str = "UNKNOWN"

    forward_secrecy: ForwardSecrecy = (
        ForwardSecrecy.UNKNOWN
    )

    duration_seconds: float | None = None

    reason_code: str | None = None

    @property
    def negotiation_confirmed(self) -> bool:

        return self.outcome is (
            CipherOutcome.NEGOTIATED
        )

    def to_dict(self) -> dict:

        return {
            "requested_protocol": (
                self.requested_protocol
            ),
            "requested_cipher": (
                self.requested_cipher
            ),
            "security_profile": (
                self.security_profile
            ),
            "outcome": self.outcome.value,
            "negotiated_protocol": (
                self.negotiated_protocol
            ),
            "negotiated_cipher": (
                self.negotiated_cipher
            ),
            "certificate_verification": (
                self.certificate_verification
            ),
            "forward_secrecy": (
                self.forward_secrecy.value
            ),
            "duration_seconds": (
                self.duration_seconds
            ),
            "reason_code": self.reason_code,
            "negotiation_confirmed": (
                self.negotiation_confirmed
            ),
        }


# ==========================================
# 4. Failure Outcome Mapping
# ==========================================

FAILURE_OUTCOMES = {
    HandshakeOutcome.PROTOCOL_REJECTED:
        CipherOutcome.PROTOCOL_REJECTED,

    HandshakeOutcome.CERTIFICATE_ERROR:
        CipherOutcome.CERTIFICATE_ERROR,

    HandshakeOutcome.CONNECTION_ERROR:
        CipherOutcome.CONNECTION_ERROR,

    HandshakeOutcome.TIMEOUT:
        CipherOutcome.TIMEOUT,

    HandshakeOutcome.OUTPUT_LIMIT:
        CipherOutcome.OUTPUT_LIMIT,

    HandshakeOutcome.EXECUTION_FAILED:
        CipherOutcome.EXECUTION_FAILED,

    HandshakeOutcome.INCONCLUSIVE:
        CipherOutcome.INCONCLUSIVE,
}


# ==========================================
# 5. Forward Secrecy Intelligence
# ==========================================

def classify_forward_secrecy(
    protocol: TLSProtocol,
    cipher_name: str,
) -> ForwardSecrecy:

    cipher = validate_cipher(
        cipher_name,
        protocol,
    )

    if protocol is TLSProtocol.TLS13:

        return (
            ForwardSecrecy.NEGOTIATION_DEPENDENT
        )

    if cipher.security_profile == "EPHEMERAL_AEAD":

        return (
            ForwardSecrecy.EPHEMERAL_KEY_EXCHANGE
        )

    if cipher.security_profile == "LEGACY_STATIC_RSA":

        return ForwardSecrecy.NOT_PROVIDED

    return ForwardSecrecy.UNKNOWN


# ==========================================
# 6. Assess Cipher Negotiation
# ==========================================

def assess_cipher_probe(
    protocol: TLSProtocol,
    cipher_name: str,
    result: TLSProbeResult,
) -> CipherFinding:

    approved = validate_cipher(
        cipher_name,
        protocol,
    )

    if not isinstance(result, TLSProbeResult):

        raise CipherIntelligenceError(
            "Invalid TLS probe result."
        )

    base = {
        "requested_protocol": protocol.value,
        "requested_cipher": approved.name,
        "security_profile": approved.security_profile,
        "duration_seconds": result.duration_seconds,
    }

    # The result must belong to the requested
    # protocol before diagnostics are interpreted.

    if result.protocol is not protocol:

        return CipherFinding(
            **base,
            outcome=CipherOutcome.PROTOCOL_MISMATCH,
            reason_code="PROBE_PROTOCOL_MISMATCH",
        )

    metadata = parse_tls_probe(result)

    if not metadata.negotiation_confirmed:

        return CipherFinding(
            **base,
            outcome=FAILURE_OUTCOMES.get(
                metadata.outcome,
                CipherOutcome.INCONCLUSIVE,
            ),
            certificate_verification=(
                metadata.certificate_verification.value
            ),
            reason_code=(
                metadata.reason_code
            ),
        )

    if metadata.negotiated_protocol != protocol.value:

        return CipherFinding(
            **base,
            outcome=CipherOutcome.PROTOCOL_MISMATCH,
            reason_code="NEGOTIATED_PROTOCOL_MISMATCH",
        )

    if (
        metadata.certificate_verification
        is not CertificateVerification.VERIFIED
    ):

        return CipherFinding(
            **base,
            outcome=CipherOutcome.CERTIFICATE_ERROR,
            certificate_verification=(
                metadata.certificate_verification.value
            ),
            reason_code="CERTIFICATE_NOT_VERIFIED",
        )

    # Do not expose unexpected cipher names.
    # Only the approved requested cipher can
    # become a confirmed negotiated cipher.

    if metadata.cipher_suite != approved.name:

        return CipherFinding(
            **base,
            outcome=CipherOutcome.CIPHER_MISMATCH,
            negotiated_protocol=protocol.value,
            certificate_verification="VERIFIED",
            reason_code="NEGOTIATED_CIPHER_MISMATCH",
        )

    return CipherFinding(
        **base,
        outcome=CipherOutcome.NEGOTIATED,
        negotiated_protocol=protocol.value,
        negotiated_cipher=approved.name,
        certificate_verification="VERIFIED",
        forward_secrecy=classify_forward_secrecy(
            protocol,
            approved.name,
        ),
    )


# ==========================================
# 7. Unattempted Cipher Findings
# ==========================================

class NotTestedReason(str, Enum):

    PROBE_LIMIT_REACHED = "PROBE_LIMIT_REACHED"

    DEADLINE_EXCEEDED = "DEADLINE_EXCEEDED"

    PROBE_ACTIVE = "PROBE_ACTIVE"

    RATE_INTERVAL_REQUIRED = "RATE_INTERVAL_REQUIRED"

    NOT_LOCALLY_AVAILABLE = "NOT_LOCALLY_AVAILABLE"

    POLICY_EXCLUDED = "POLICY_EXCLUDED"


def build_not_tested_finding(
    protocol: TLSProtocol,
    cipher_name: str,
    reason: NotTestedReason,
) -> CipherFinding:

    approved = validate_cipher(
        cipher_name,
        protocol,
    )

    if not isinstance(reason, NotTestedReason):

        raise CipherIntelligenceError(
            "Invalid not-tested reason."
        )

    return CipherFinding(
        requested_protocol=protocol.value,
        requested_cipher=approved.name,
        security_profile=approved.security_profile,
        outcome=CipherOutcome.NOT_TESTED,
        reason_code=reason.value,
    )
