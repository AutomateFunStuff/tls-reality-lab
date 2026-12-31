import math

from dataclasses import dataclass, asdict
from enum import Enum

from app.services.tls_pqc_policy import (
    APPROVED_PQC_GROUPS,
    validate_pqc_group,
)

from app.services.tls_group_intelligence import (
    normalize_group_name,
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


class PQCIntelligenceError(ValueError):
    """Invalid PQC intelligence input."""


# ==========================================
# 1. Negotiation Outcomes
# ==========================================

class PQCNegotiationOutcome(str, Enum):

    NEGOTIATED = "NEGOTIATED"

    GROUP_MISMATCH = "GROUP_MISMATCH"

    CLASSICAL_GROUP_OBSERVED = (
        "CLASSICAL_GROUP_OBSERVED"
    )

    INCONCLUSIVE = "INCONCLUSIVE"

    CERTIFICATE_ERROR = "CERTIFICATE_ERROR"

    PROTOCOL_REJECTED = "PROTOCOL_REJECTED"

    CONNECTION_ERROR = "CONNECTION_ERROR"

    TIMEOUT = "TIMEOUT"

    OUTPUT_LIMIT = "OUTPUT_LIMIT"

    EXECUTION_FAILED = "EXECUTION_FAILED"

    NOT_TESTED = "NOT_TESTED"


class PQCNotTestedReason(str, Enum):

    NOT_LOCALLY_AVAILABLE = (
        "NOT_LOCALLY_AVAILABLE"
    )

    POLICY_EXCLUDED = "POLICY_EXCLUDED"


# ==========================================
# 2. Approved Group Normalization
# ==========================================

PQC_GROUP_ALIASES = {
    group.name.lower(): group.name
    for group in APPROVED_PQC_GROUPS
}


def normalize_pqc_group(name):

    if (
        not isinstance(name, str)
        or not name
        or len(name) > 128
        or not name.isascii()
    ):

        return None

    return PQC_GROUP_ALIASES.get(
        name.lower()
    )


def safe_duration(value):

    if type(value) not in (int, float):

        return None

    if not 0 <= value <= 3600:

        return None

    if not math.isfinite(value):

        return None

    return float(value)


# ==========================================
# 3. Sanitized PQC Finding
# ==========================================

@dataclass(frozen=True, slots=True)
class PQCNegotiationFinding:

    requested_protocol: str

    requested_group: str

    requested_classification: str

    outcome: PQCNegotiationOutcome

    negotiated_protocol: str | None = None

    negotiated_group: str | None = None

    certificate_verification: str = "UNKNOWN"

    key_exchange_classification: str = "UNKNOWN"

    classical_component: str | None = None

    pqc_component: str | None = None

    kem_security_category: int | None = None

    pqc_key_establishment: str = "UNKNOWN"

    hndl_assessment: str = "UNKNOWN"

    authentication_readiness: str = "NOT_ASSESSED"

    certificate_chain_readiness: str = "NOT_ASSESSED"

    overall_pqc_readiness: str = "NOT_ASSESSED"

    duration_seconds: float | None = None

    reason_code: str | None = None

    @property
    def negotiation_confirmed(self):

        return (
            self.outcome
            is PQCNegotiationOutcome.NEGOTIATED
        )

    def to_dict(self):

        result = asdict(self)

        result["outcome"] = self.outcome.value

        result["negotiation_confirmed"] = (
            self.negotiation_confirmed
        )

        return result


# ==========================================
# 4. Handshake Failure Mapping
# ==========================================

FAILURE_OUTCOMES = {

    HandshakeOutcome.INCONCLUSIVE:
        PQCNegotiationOutcome.INCONCLUSIVE,

    HandshakeOutcome.CERTIFICATE_ERROR:
        PQCNegotiationOutcome.CERTIFICATE_ERROR,

    HandshakeOutcome.PROTOCOL_REJECTED:
        PQCNegotiationOutcome.PROTOCOL_REJECTED,

    HandshakeOutcome.CONNECTION_ERROR:
        PQCNegotiationOutcome.CONNECTION_ERROR,

    HandshakeOutcome.TIMEOUT:
        PQCNegotiationOutcome.TIMEOUT,

    HandshakeOutcome.OUTPUT_LIMIT:
        PQCNegotiationOutcome.OUTPUT_LIMIT,

    HandshakeOutcome.EXECUTION_FAILED:
        PQCNegotiationOutcome.EXECUTION_FAILED,
}


# ==========================================
# 5. PQC Negotiation Assessment
# ==========================================

def assess_pqc_probe(
    requested_group: str,
    probe: TLSProbeResult,
) -> PQCNegotiationFinding:

    group = validate_pqc_group(
        requested_group,
        TLSProtocol.TLS13,
    )

    if not isinstance(probe, TLSProbeResult):

        raise PQCIntelligenceError(
            "INVALID_PQC_PROBE_RESULT"
        )

    base = {
        "requested_protocol": TLSProtocol.TLS13.value,
        "requested_group": group.name,
        "requested_classification": (
            group.classification
        ),
        "duration_seconds": safe_duration(
            probe.duration_seconds
        ),
    }

    if probe.protocol is not TLSProtocol.TLS13:

        return PQCNegotiationFinding(
            **base,
            outcome=PQCNegotiationOutcome.INCONCLUSIVE,
            reason_code="PROBE_PROTOCOL_MISMATCH",
        )

    metadata = parse_tls_probe(probe)

    if not metadata.negotiation_confirmed:

        return PQCNegotiationFinding(
            **base,
            outcome=FAILURE_OUTCOMES.get(
                metadata.outcome,
                PQCNegotiationOutcome.INCONCLUSIVE,
            ),
            certificate_verification=(
                metadata.certificate_verification.value
            ),
            reason_code=metadata.reason_code,
        )

    if (
        metadata.negotiated_protocol
        != TLSProtocol.TLS13.value
        or metadata.certificate_verification
        is not CertificateVerification.VERIFIED
    ):

        return PQCNegotiationFinding(
            **base,
            outcome=PQCNegotiationOutcome.INCONCLUSIVE,
            reason_code="INSUFFICIENT_VERIFIED_EVIDENCE",
        )

    verified = {
        "negotiated_protocol": TLSProtocol.TLS13.value,
        "certificate_verification": "VERIFIED",
    }

    observed_pqc_group = normalize_pqc_group(
        metadata.key_exchange_group
    )

    observed_classical_group = normalize_group_name(
        metadata.key_exchange_group
    )

    # A classical group is unexpected because
    # the PQC executor offers a single PQC group.

    if observed_classical_group is not None:

        return PQCNegotiationFinding(
            **base,
            **verified,
            outcome=(
                PQCNegotiationOutcome
                .CLASSICAL_GROUP_OBSERVED
            ),
            negotiated_group=observed_classical_group,
            reason_code="UNEXPECTED_CLASSICAL_GROUP",
        )

    if observed_pqc_group is None:

        return PQCNegotiationFinding(
            **base,
            **verified,
            outcome=PQCNegotiationOutcome.INCONCLUSIVE,
            reason_code=(
                "GROUP_EVIDENCE_MISSING_OR_UNRECOGNIZED"
            ),
        )

    if observed_pqc_group != group.name:

        return PQCNegotiationFinding(
            **base,
            **verified,
            outcome=(
                PQCNegotiationOutcome.GROUP_MISMATCH
            ),
            negotiated_group=observed_pqc_group,
            reason_code="NEGOTIATED_GROUP_MISMATCH",
        )

    key_establishment = (
        "HYBRID"
        if group.classification == "HYBRID"
        else "STANDALONE_PQC"
    )

    return PQCNegotiationFinding(
        **base,
        **verified,
        outcome=PQCNegotiationOutcome.NEGOTIATED,
        negotiated_group=group.name,
        key_exchange_classification=(
            group.classification
        ),
        classical_component=group.classical_component,
        pqc_component=group.pqc_component,
        kem_security_category=(
            group.kem_security_category
        ),
        pqc_key_establishment=key_establishment,
        hndl_assessment=(
            "CONDITIONALLY_MITIGATED"
        ),
    )


# ==========================================
# 6. Untested PQC Findings
# ==========================================

def make_untested_pqc_finding(
    requested_group: str,
    reason: BudgetReason | PQCNotTestedReason,
) -> PQCNegotiationFinding:

    group = validate_pqc_group(
        requested_group,
        TLSProtocol.TLS13,
    )

    if not isinstance(
        reason,
        (BudgetReason, PQCNotTestedReason),
    ):

        raise PQCIntelligenceError(
            "INVALID_NOT_TESTED_REASON"
        )

    return PQCNegotiationFinding(
        requested_protocol=TLSProtocol.TLS13.value,
        requested_group=group.name,
        requested_classification=group.classification,
        outcome=PQCNegotiationOutcome.NOT_TESTED,
        reason_code=reason.value,
    )
