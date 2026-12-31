import json

import pytest

from app.services.tls_pqc_policy import (
    APPROVED_PQC_GROUPS,
    PQCPolicyError,
)

from app.services.tls_pqc_intelligence import (
    PQCIntelligenceError,
    PQCNegotiationOutcome,
    PQCNotTestedReason,
    normalize_pqc_group,
    assess_pqc_probe,
    make_untested_pqc_finding,
    safe_duration,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
)

from app.services.scan_budget import (
    BudgetReason,
)


TLS13 = TLSProtocol.TLS13

DEFAULT_GROUP = "X25519MLKEM768"

GROUP_NAMES = tuple(
    group.name
    for group in APPROVED_PQC_GROUPS
)


def make_probe(
    group=DEFAULT_GROUP,
    *,
    protocol=TLS13,
    duration=0.02,
):

    lines = [
        "CONNECTION ESTABLISHED",
        "Protocol version: TLSv1.3",
        "Ciphersuite: TLS_AES_256_GCM_SHA384",
        "Verification: OK",
    ]

    if group is not None:

        lines.append(
            f"Negotiated TLS1.3 group: {group}"
        )

    return TLSProbeResult(
        protocol=protocol,
        status=TLSProbeStatus.COMPLETED,
        returncode=0,
        duration_seconds=duration,
        diagnostic_output=(
            "\n".join(lines).encode("utf-8")
        ),
    )


# ==========================================
# 1. Exact PQC Negotiation
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "group",
    APPROVED_PQC_GROUPS,
)
def test_exact_pqc_negotiation(group):

    finding = assess_pqc_probe(
        group.name,
        make_probe(group.name),
    )

    assert finding.outcome is (
        PQCNegotiationOutcome.NEGOTIATED
    )

    assert finding.negotiation_confirmed is True

    assert finding.negotiated_group == group.name

    assert finding.negotiated_protocol == "TLSv1.3"

    assert finding.certificate_verification == (
        "VERIFIED"
    )

    assert finding.key_exchange_classification == (
        group.classification
    )

    assert finding.classical_component == (
        group.classical_component
    )

    assert finding.pqc_component == (
        group.pqc_component
    )

    assert finding.kem_security_category == (
        group.kem_security_category
    )

    assert finding.pqc_key_establishment == (
        "HYBRID"
        if group.classification == "HYBRID"
        else "STANDALONE_PQC"
    )

    assert finding.hndl_assessment == (
        "CONDITIONALLY_MITIGATED"
    )

    assert finding.authentication_readiness == (
        "NOT_ASSESSED"
    )

    assert finding.certificate_chain_readiness == (
        "NOT_ASSESSED"
    )

    assert finding.overall_pqc_readiness == (
        "NOT_ASSESSED"
    )


# ==========================================
# 2. Group Name Normalization
# 6 tests
# ==========================================

@pytest.mark.parametrize("name", GROUP_NAMES)
def test_normalization(name):

    assert normalize_pqc_group(
        name.lower()
    ) == name

    assert normalize_pqc_group(
        name.upper()
    ) == name

    finding = assess_pqc_probe(
        name,
        make_probe(name.lower()),
    )

    assert finding.negotiation_confirmed is True


# ==========================================
# 3. Missing or Unknown Evidence
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "observed",
    [
        None,
        "UNKNOWN_GROUP",
        "MLKEM",
        "DH",
        "X448MLKEM1024",
        "ML-KEM-768",
    ],
)
def test_unknown_evidence(observed):

    finding = assess_pqc_probe(
        DEFAULT_GROUP,
        make_probe(observed),
    )

    assert finding.outcome is (
        PQCNegotiationOutcome.INCONCLUSIVE
    )

    assert finding.negotiation_confirmed is False

    assert finding.negotiated_group is None

    assert finding.pqc_component is None

    assert finding.kem_security_category is None

    assert finding.hndl_assessment == "UNKNOWN"


# ==========================================
# 4. Unexpected Classical Evidence
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "observed",
    [
        "X25519",
        "prime256v1",
        "ffdhe2048",
    ],
)
def test_classical_group_observed(observed):

    finding = assess_pqc_probe(
        DEFAULT_GROUP,
        make_probe(observed),
    )

    assert finding.outcome is (
        PQCNegotiationOutcome
        .CLASSICAL_GROUP_OBSERVED
    )

    assert finding.negotiation_confirmed is False

    assert finding.reason_code == (
        "UNEXPECTED_CLASSICAL_GROUP"
    )

    assert finding.pqc_key_establishment == (
        "UNKNOWN"
    )

    assert finding.hndl_assessment == "UNKNOWN"


# ==========================================
# 5. PQC Group Mismatch
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "requested,observed",
    [
        ("X25519MLKEM768", "MLKEM768"),
        ("MLKEM768", "MLKEM1024"),
        (
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
        ),
    ],
)
def test_pqc_group_mismatch(
    requested,
    observed,
):

    finding = assess_pqc_probe(
        requested,
        make_probe(observed),
    )

    assert finding.outcome is (
        PQCNegotiationOutcome.GROUP_MISMATCH
    )

    assert finding.negotiation_confirmed is False

    assert finding.negotiated_group == observed

    assert finding.pqc_component is None

    assert finding.reason_code == (
        "NEGOTIATED_GROUP_MISMATCH"
    )


# ==========================================
# 6. Execution Failures
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "status,outcome",
    [
        (
            TLSProbeStatus.TIMEOUT,
            PQCNegotiationOutcome.TIMEOUT,
        ),
        (
            TLSProbeStatus.OUTPUT_LIMIT,
            PQCNegotiationOutcome.OUTPUT_LIMIT,
        ),
        (
            TLSProbeStatus.EXECUTION_FAILED,
            PQCNegotiationOutcome.EXECUTION_FAILED,
        ),
    ],
)
def test_execution_failure(status, outcome):

    probe = TLSProbeResult(
        protocol=TLS13,
        status=status,
    )

    finding = assess_pqc_probe(
        DEFAULT_GROUP,
        probe,
    )

    assert finding.outcome is outcome

    assert finding.negotiation_confirmed is False

    assert finding.pqc_component is None


# ==========================================
# 7. TLS Handshake Failures
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "diagnostics,outcome",
    [
        (
            b"certificate verify failed",
            PQCNegotiationOutcome.CERTIFICATE_ERROR,
        ),
        (
            b"tlsv1 alert protocol version",
            PQCNegotiationOutcome.PROTOCOL_REJECTED,
        ),
        (
            b"Connection refused",
            PQCNegotiationOutcome.CONNECTION_ERROR,
        ),
        (
            b"handshake failure",
            PQCNegotiationOutcome.INCONCLUSIVE,
        ),
    ],
)
def test_handshake_failure(
    diagnostics,
    outcome,
):

    probe = TLSProbeResult(
        protocol=TLS13,
        status=TLSProbeStatus.NONZERO_EXIT,
        returncode=1,
        diagnostic_output=diagnostics,
    )

    finding = assess_pqc_probe(
        DEFAULT_GROUP,
        probe,
    )

    assert finding.outcome is outcome

    assert finding.negotiation_confirmed is False

    assert finding.hndl_assessment == "UNKNOWN"


# ==========================================
# 8. Protocol Mismatch
# 1 test
# ==========================================

def test_protocol_mismatch():

    finding = assess_pqc_probe(
        DEFAULT_GROUP,
        make_probe(
            protocol=TLSProtocol.TLS12
        ),
    )

    assert finding.outcome is (
        PQCNegotiationOutcome.INCONCLUSIVE
    )

    assert finding.reason_code == (
        "PROBE_PROTOCOL_MISMATCH"
    )

    assert finding.negotiation_confirmed is False


# ==========================================
# 9. Untested Findings
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "reason",
    [
        BudgetReason.PROBE_LIMIT_REACHED,
        BudgetReason.DEADLINE_EXCEEDED,
        PQCNotTestedReason.NOT_LOCALLY_AVAILABLE,
        PQCNotTestedReason.POLICY_EXCLUDED,
    ],
)
def test_untested_findings(reason):

    finding = make_untested_pqc_finding(
        DEFAULT_GROUP,
        reason,
    )

    assert finding.outcome is (
        PQCNegotiationOutcome.NOT_TESTED
    )

    assert finding.reason_code == reason.value

    assert finding.negotiation_confirmed is False

    assert finding.pqc_key_establishment == (
        "UNKNOWN"
    )

    assert finding.kem_security_category is None


# ==========================================
# 10. Invalid Inputs
# 2 tests
# ==========================================

def test_invalid_probe():

    with pytest.raises(PQCIntelligenceError):

        assess_pqc_probe(
            DEFAULT_GROUP,
            None,
        )


def test_invalid_group():

    with pytest.raises(PQCPolicyError):

        assess_pqc_probe(
            "X25519",
            make_probe(),
        )


# ==========================================
# 11. Serialization and Privacy
# 2 tests
# ==========================================

def test_serialization_and_privacy():

    finding = assess_pqc_probe(
        DEFAULT_GROUP,
        make_probe(),
    )

    report = finding.to_dict()

    serialized = json.dumps(
        report,
        allow_nan=False,
    )

    assert json.loads(serialized) == report

    assert report["outcome"] == "NEGOTIATED"

    assert report["negotiation_confirmed"] is True

    forbidden = (
        "diagnostic_output",
        "CONNECTION ESTABLISHED",
        "CLIENT_RANDOM",
        "TRAFFIC_SECRET",
        "Master-Key",
        "BEGIN PRIVATE KEY",
        "session_ticket",
        "keylog",
        "stdout",
        "stderr",
    )

    for marker in forbidden:

        assert marker not in serialized


def test_invalid_duration_and_reason():

    for value in (
        None,
        True,
        -1,
        float("nan"),
        float("inf"),
        3601,
        "0.02",
    ):

        assert safe_duration(value) is None

    finding = assess_pqc_probe(
        DEFAULT_GROUP,
        make_probe(duration=float("nan")),
    )

    assert finding.duration_seconds is None

    json.dumps(
        finding.to_dict(),
        allow_nan=False,
    )

    with pytest.raises(PQCIntelligenceError):

        make_untested_pqc_finding(
            DEFAULT_GROUP,
            "UNAPPROVED_REASON",
        )
