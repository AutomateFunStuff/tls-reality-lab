import math

from dataclasses import dataclass, asdict
from enum import Enum

from app.services.tls_group_policy import (
    validate_group,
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

from app.services.scan_budget import (
    BudgetReason,
)


class GroupIntelligenceError(ValueError):
    pass


# ==========================================
# 1. Group Negotiation Outcomes
# ==========================================

class GroupNegotiationOutcome(str, Enum):

    NEGOTIATED = "NEGOTIATED"

    GROUP_MISMATCH = "GROUP_MISMATCH"

    INCONCLUSIVE = "INCONCLUSIVE"

    CERTIFICATE_ERROR = "CERTIFICATE_ERROR"

    PROTOCOL_REJECTED = "PROTOCOL_REJECTED"

    CONNECTION_ERROR = "CONNECTION_ERROR"

    TIMEOUT = "TIMEOUT"

    OUTPUT_LIMIT = "OUTPUT_LIMIT"

    EXECUTION_FAILED = "EXECUTION_FAILED"

    NOT_TESTED = "NOT_TESTED"


# ==========================================
# 2. Known Group Aliases
# ==========================================

GROUP_ALIASES = {
    "x25519": "X25519",
    "x448": "X448",

    "secp256r1": "secp256r1",
    "prime256v1": "secp256r1",
    "p-256": "secp256r1",

    "secp384r1": "secp384r1",
    "p-384": "secp384r1",

    "secp521r1": "secp521r1",
    "p-521": "secp521r1",

    "ffdhe2048": "ffdhe2048",
    "ffdhe3072": "ffdhe3072",
}


def normalize_group_name(
    name: str | None,
) -> str | None:

    if (
        not isinstance(name, str)
        or not name
        or len(name) > 128
        or not name.isascii()
    ):

        return None

    return GROUP_ALIASES.get(
        name.lower()
    )


# ==========================================
# 3. Sanitized Finding Model
# ==========================================

@dataclass(frozen=True, slots=True)
class GroupNegotiationFinding:

    requested_protocol: str

    requested_group: str

    requested_family: str

    outcome: GroupNegotiationOutcome

    negotiated_protocol: str | None = None

    negotiated_group: str | None = None

    certificate_verification: str = "UNKNOWN"

    key_exchange_classification: str = "UNKNOWN"

    classical_security_bits: int | None = None

    pqc_key_establishment: str = "UNKNOWN"

    duration_seconds: float | None = None

    reason_code: str | None = None

    @property
    def negotiation_confirmed(self) -> bool:

        return (
            self.outcome
            is GroupNegotiationOutcome.NEGOTIATED
        )

    def to_dict(self) -> dict:

        result = asdict(self)

        result["outcome"] = self.outcome.value

        result["negotiation_confirmed"] = (
            self.negotiation_confirmed
        )

        return result


# ==========================================
# 4. Safe Failure Mapping
# ==========================================

FAILURE_OUTCOMES = {
    HandshakeOutcome.INCONCLUSIVE:
        GroupNegotiationOutcome.INCONCLUSIVE,

    HandshakeOutcome.CERTIFICATE_ERROR:
        GroupNegotiationOutcome.CERTIFICATE_ERROR,

    HandshakeOutcome.PROTOCOL_REJECTED:
        GroupNegotiationOutcome.PROTOCOL_REJECTED,

    HandshakeOutcome.CONNECTION_ERROR:
        GroupNegotiationOutcome.CONNECTION_ERROR,

    HandshakeOutcome.TIMEOUT:
        GroupNegotiationOutcome.TIMEOUT,

    HandshakeOutcome.OUTPUT_LIMIT:
        GroupNegotiationOutcome.OUTPUT_LIMIT,

    HandshakeOutcome.EXECUTION_FAILED:
        GroupNegotiationOutcome.EXECUTION_FAILED,
}


def safe_duration(value):

    if (
        type(value) in (int, float)
        and 0 <= value <= 3600
        and math.isfinite(value)
    ):

        return float(value)

    return None


# ==========================================
# 5. Group Negotiation Assessment
# ==========================================

def assess_group_probe(
    requested_group: str,
    probe: TLSProbeResult,
) -> GroupNegotiationFinding:

    approved = validate_group(
        requested_group,
        TLSProtocol.TLS13,
    )

    if not isinstance(probe, TLSProbeResult):

        raise GroupIntelligenceError(
            "Invalid TLS probe result."
        )

    base = {
        "requested_protocol": TLSProtocol.TLS13.value,
        "requested_group": approved.name,
        "requested_family": approved.family,
        "duration_seconds": safe_duration(
            probe.duration_seconds
        ),
    }

    if probe.protocol is not TLSProtocol.TLS13:

        return GroupNegotiationFinding(
            **base,
            outcome=(
                GroupNegotiationOutcome.INCONCLUSIVE
            ),
            reason_code="PROBE_PROTOCOL_MISMATCH",
        )

    metadata = parse_tls_probe(probe)

    verification = (
        metadata.certificate_verification.value
    )

    if not metadata.negotiation_confirmed:

        return GroupNegotiationFinding(
            **base,
            outcome=FAILURE_OUTCOMES.get(
                metadata.outcome,
                GroupNegotiationOutcome.INCONCLUSIVE,
            ),
            certificate_verification=verification,
            reason_code=metadata.reason_code,
        )

    if (
        metadata.negotiated_protocol
        != TLSProtocol.TLS13.value
        or metadata.certificate_verification
        is not CertificateVerification.VERIFIED
    ):

        return GroupNegotiationFinding(
            **base,
            outcome=(
                GroupNegotiationOutcome.INCONCLUSIVE
            ),
            reason_code="INSUFFICIENT_VERIFIED_EVIDENCE",
        )

    observed = normalize_group_name(
        metadata.key_exchange_group
    )

    if observed is None:

        return GroupNegotiationFinding(
            **base,
            outcome=(
                GroupNegotiationOutcome.INCONCLUSIVE
            ),
            negotiated_protocol=(
                metadata.negotiated_protocol
            ),
            certificate_verification=verification,
            reason_code=(
                "GROUP_EVIDENCE_MISSING_OR_UNRECOGNIZED"
            ),
        )

    if observed != approved.name:

        return GroupNegotiationFinding(
            **base,
            outcome=(
                GroupNegotiationOutcome.GROUP_MISMATCH
            ),
            negotiated_protocol=(
                metadata.negotiated_protocol
            ),
            negotiated_group=observed,
            certificate_verification=verification,
            reason_code="NEGOTIATED_GROUP_MISMATCH",
        )

    return GroupNegotiationFinding(
        **base,
        outcome=GroupNegotiationOutcome.NEGOTIATED,
        negotiated_protocol=(
            metadata.negotiated_protocol
        ),
        negotiated_group=observed,
        certificate_verification=verification,
        key_exchange_classification="CLASSICAL",
        classical_security_bits=(
            approved.classical_security_bits
        ),
        pqc_key_establishment="NOT_PROVIDED",
    )


# ==========================================
# 6. Untested Group Findings
# ==========================================

def make_untested_group_finding(
    requested_group: str,
    reason: BudgetReason,
) -> GroupNegotiationFinding:

    approved = validate_group(
        requested_group,
        TLSProtocol.TLS13,
    )

    if not isinstance(reason, BudgetReason):

        raise GroupIntelligenceError(
            "Invalid untested group reason."
        )

    return GroupNegotiationFinding(
        requested_protocol=TLSProtocol.TLS13.value,
        requested_group=approved.name,
        requested_family=approved.family,
        outcome=GroupNegotiationOutcome.NOT_TESTED,
        reason_code=reason.value,
    )
