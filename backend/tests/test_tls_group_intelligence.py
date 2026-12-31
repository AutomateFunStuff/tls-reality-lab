import json

import pytest

from app.services.tls_group_policy import (
    APPROVED_CLASSICAL_GROUPS,
    GroupPolicyError,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
)

from app.services.scan_budget import (
    BudgetReason,
)

from app.services.tls_group_intelligence import (
    GroupIntelligenceError,
    GroupNegotiationOutcome,
    normalize_group_name,
    assess_group_probe,
    make_untested_group_finding,
)


TLS13 = TLSProtocol.TLS13

TLS12 = TLSProtocol.TLS12


# ==========================================
# 1. Synthetic TLS Diagnostics
# ==========================================

def make_probe(
    group="X25519",
    *,
    status=TLSProbeStatus.COMPLETED,
    protocol=TLS13,
    returncode=0,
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
        status=status,
        returncode=returncode,
        duration_seconds=0.02,
        diagnostic_output=(
            "\n".join(lines).encode()
        ),
    )


# ==========================================
# 2. Exact Group Negotiation
# 7 tests
# ==========================================

@pytest.mark.parametrize(
    "group",
    APPROVED_CLASSICAL_GROUPS,
)
def test_exact_group_negotiation(group):

    finding = assess_group_probe(
        group.name,
        make_probe(group.name),
    )

    assert finding.outcome is (
        GroupNegotiationOutcome.NEGOTIATED
    )

    assert finding.negotiation_confirmed is True

    assert finding.requested_group == group.name

    assert finding.negotiated_group == group.name

    assert finding.requested_family == group.family

    assert finding.certificate_verification == (
        "VERIFIED"
    )

    assert finding.key_exchange_classification == (
        "CLASSICAL"
    )

    assert finding.classical_security_bits == (
        group.classical_security_bits
    )

    assert finding.pqc_key_establishment == (
        "NOT_PROVIDED"
    )


# ==========================================
# 3. Known Alias Handling
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "observed, requested",
    [
        ("x25519", "X25519"),
        ("x448", "X448"),
        ("prime256v1", "secp256r1"),
        ("P-256", "secp256r1"),
        ("P-384", "secp384r1"),
        ("P-521", "secp521r1"),
    ],
)
def test_group_alias(observed, requested):

    assert normalize_group_name(
        observed
    ) == requested

    finding = assess_group_probe(
        requested,
        make_probe(observed),
    )

    assert finding.negotiation_confirmed is True

    assert finding.negotiated_group == requested


# ==========================================
# 4. Unknown Group Evidence
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "observed",
    [
        None,
        "UNKNOWN_GROUP",
        "DH",
        "X25519MLKEM768",
        "MLKEM768",
        "ffdhe8192",
    ],
)
def test_unrecognized_group(observed):

    finding = assess_group_probe(
        "X25519",
        make_probe(observed),
    )

    assert finding.outcome is (
        GroupNegotiationOutcome.INCONCLUSIVE
    )

    assert finding.negotiation_confirmed is False

    assert finding.negotiated_group is None

    assert finding.classical_security_bits is None

    assert finding.pqc_key_establishment == (
        "UNKNOWN"
    )

    assert finding.reason_code == (
        "GROUP_EVIDENCE_MISSING_OR_UNRECOGNIZED"
    )


# ==========================================
# 5. Group Mismatch
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "observed",
    [
        "secp256r1",
        "X448",
        "ffdhe2048",
    ],
)
def test_group_mismatch(observed):

    finding = assess_group_probe(
        "X25519",
        make_probe(observed),
    )

    assert finding.outcome is (
        GroupNegotiationOutcome.GROUP_MISMATCH
    )

    assert finding.negotiation_confirmed is False

    assert finding.negotiated_group == observed

    assert finding.classical_security_bits is None

    assert finding.key_exchange_classification == (
        "UNKNOWN"
    )

    assert finding.reason_code == (
        "NEGOTIATED_GROUP_MISMATCH"
    )


# ==========================================
# 6. Execution Failure Handling
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "status, expected",
    [
        (
            TLSProbeStatus.TIMEOUT,
            GroupNegotiationOutcome.TIMEOUT,
        ),
        (
            TLSProbeStatus.OUTPUT_LIMIT,
            GroupNegotiationOutcome.OUTPUT_LIMIT,
        ),
        (
            TLSProbeStatus.EXECUTION_FAILED,
            GroupNegotiationOutcome.EXECUTION_FAILED,
        ),
    ],
)
def test_execution_failure(status, expected):

    probe = TLSProbeResult(
        protocol=TLS13,
        status=status,
    )

    finding = assess_group_probe(
        "X25519",
        probe,
    )

    assert finding.outcome is expected

    assert finding.negotiation_confirmed is False

    assert finding.negotiated_group is None

    assert finding.pqc_key_establishment == (
        "UNKNOWN"
    )


# ==========================================
# 7. Handshake Failure Handling
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "diagnostics, expected",
    [
        (
            b"certificate verify failed",
            GroupNegotiationOutcome.CERTIFICATE_ERROR,
        ),
        (
            b"tlsv1 alert protocol version",
            GroupNegotiationOutcome.PROTOCOL_REJECTED,
        ),
        (
            b"Connection refused",
            GroupNegotiationOutcome.CONNECTION_ERROR,
        ),
        (
            b"sslv3 alert handshake failure",
            GroupNegotiationOutcome.INCONCLUSIVE,
        ),
    ],
)
def test_handshake_failure(
    diagnostics,
    expected,
):

    probe = TLSProbeResult(
        protocol=TLS13,
        status=TLSProbeStatus.NONZERO_EXIT,
        returncode=1,
        diagnostic_output=diagnostics,
    )

    finding = assess_group_probe(
        "X25519",
        probe,
    )

    assert finding.outcome is expected

    assert finding.negotiation_confirmed is False

    assert finding.negotiated_group is None

    assert finding.classical_security_bits is None


# ==========================================
# 8. Protocol Mismatch
# 1 test
# ==========================================

def test_probe_protocol_mismatch():

    finding = assess_group_probe(
        "X25519",
        make_probe(protocol=TLS12),
    )

    assert finding.outcome is (
        GroupNegotiationOutcome.INCONCLUSIVE
    )

    assert finding.reason_code == (
        "PROBE_PROTOCOL_MISMATCH"
    )

    assert finding.negotiation_confirmed is False


# ==========================================
# 9. Untested Group Findings
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "reason",
    [
        BudgetReason.PROBE_LIMIT_REACHED,
        BudgetReason.DEADLINE_EXCEEDED,
        BudgetReason.PROBE_ACTIVE,
        BudgetReason.RATE_INTERVAL_REQUIRED,
    ],
)
def test_untested_group(reason):

    finding = make_untested_group_finding(
        "X25519",
        reason,
    )

    assert finding.outcome is (
        GroupNegotiationOutcome.NOT_TESTED
    )

    assert finding.negotiation_confirmed is False

    assert finding.negotiated_group is None

    assert finding.duration_seconds is None

    assert finding.reason_code == reason.value


# ==========================================
# 10. Invalid Inputs
# 3 tests
# ==========================================

def test_invalid_requested_group():

    with pytest.raises(GroupPolicyError):

        assess_group_probe(
            "X25519MLKEM768",
            make_probe(),
        )


def test_invalid_probe():

    with pytest.raises(GroupIntelligenceError):

        assess_group_probe(
            "X25519",
            None,
        )


def test_invalid_untested_reason():

    with pytest.raises(GroupIntelligenceError):

        make_untested_group_finding(
            "X25519",
            "UNTRUSTED_REASON",
        )


# ==========================================
# 11. Report Integrity and Privacy
# 3 tests
# ==========================================

def test_serialization():

    finding = assess_group_probe(
        "X25519",
        make_probe(),
    )

    report = finding.to_dict()

    assert report["outcome"] == "NEGOTIATED"

    assert report["negotiation_confirmed"] is True

    assert json.loads(
        json.dumps(report, allow_nan=False)
    ) == report


def test_report_privacy():

    probe = TLSProbeResult(
        protocol=TLS13,
        status=TLSProbeStatus.NONZERO_EXIT,
        returncode=1,
        diagnostic_output=(
            b"CLIENT_RANDOM TEST_PRIVATE_MARKER"
        ),
    )

    finding = assess_group_probe(
        "X25519",
        probe,
    )

    serialized = json.dumps(
        finding.to_dict()
    )

    for marker in (
        "CLIENT_RANDOM",
        "TEST_PRIVATE_MARKER",
        "diagnostic_output",
        "CONNECTION ESTABLISHED",
        "Master-Key",
        "TRAFFIC_SECRET",
    ):

        assert marker not in serialized


def test_invalid_duration():

    probe = TLSProbeResult(
        protocol=TLS13,
        status=TLSProbeStatus.TIMEOUT,
        duration_seconds=float("nan"),
    )

    finding = assess_group_probe(
        "X25519",
        probe,
    )

    assert finding.duration_seconds is None

    json.dumps(
        finding.to_dict(),
        allow_nan=False,
    )
