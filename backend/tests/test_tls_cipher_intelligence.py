import json

import pytest

from app.services.tls_cipher_policy import (
    APPROVED_CIPHERS,
    CipherPolicyError,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
)

from app.services.tls_cipher_intelligence import (
    CipherIntelligenceError,
    CipherOutcome,
    ForwardSecrecy,
    NotTestedReason,
    assess_cipher_probe,
    build_not_tested_finding,
)


TLS13 = TLSProtocol.TLS13

TLS12 = TLSProtocol.TLS12

CIPHER13 = "TLS_AES_256_GCM_SHA384"

CIPHER12 = "ECDHE-RSA-AES256-GCM-SHA384"


def successful_probe(
    protocol=TLS13,
    cipher=CIPHER13,
    verification="OK",
    extra="",
):

    diagnostic = (
        "CONNECTION ESTABLISHED\n"
        f"Protocol version: {protocol.value}\n"
        f"Ciphersuite: {cipher}\n"
        f"Verification: {verification}\n"
        f"{extra}"
    )

    return TLSProbeResult(
        protocol=protocol,
        status=TLSProbeStatus.COMPLETED,
        returncode=0,
        duration_seconds=0.02,
        diagnostic_output=diagnostic.encode(),
    )


# ==========================================
# 1. Approved Cipher Negotiation
# 12 tests
# ==========================================

@pytest.mark.parametrize(
    "cipher",
    APPROVED_CIPHERS,
)
def test_approved_cipher_negotiation(cipher):

    result = successful_probe(
        protocol=cipher.protocol,
        cipher=cipher.name,
    )

    finding = assess_cipher_probe(
        cipher.protocol,
        cipher.name,
        result,
    )

    assert finding.negotiation_confirmed

    assert finding.outcome is (
        CipherOutcome.NEGOTIATED
    )

    assert finding.negotiated_cipher == cipher.name

    assert finding.negotiated_protocol == (
        cipher.protocol.value
    )

    assert finding.certificate_verification == (
        "VERIFIED"
    )


# ==========================================
# 2. Forward Secrecy Intelligence
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "protocol, cipher, expected",
    [
        (
            TLS13,
            CIPHER13,
            ForwardSecrecy.NEGOTIATION_DEPENDENT,
        ),
        (
            TLS12,
            CIPHER12,
            ForwardSecrecy.EPHEMERAL_KEY_EXCHANGE,
        ),
        (
            TLS12,
            "DHE-RSA-AES256-GCM-SHA384",
            ForwardSecrecy.EPHEMERAL_KEY_EXCHANGE,
        ),
        (
            TLS12,
            "AES256-GCM-SHA384",
            ForwardSecrecy.NOT_PROVIDED,
        ),
    ],
)
def test_forward_secrecy(
    protocol,
    cipher,
    expected,
):

    finding = assess_cipher_probe(
        protocol,
        cipher,
        successful_probe(protocol, cipher),
    )

    assert finding.forward_secrecy is expected


# ==========================================
# 3. Negotiation Mismatch
# 4 tests
# ==========================================

def test_tls13_cipher_mismatch():

    result = successful_probe(
        cipher="TLS_AES_128_GCM_SHA256"
    )

    finding = assess_cipher_probe(
        TLS13,
        CIPHER13,
        result,
    )

    assert finding.outcome is (
        CipherOutcome.CIPHER_MISMATCH
    )

    assert not finding.negotiation_confirmed

    assert finding.negotiated_cipher is None


def test_tls12_cipher_mismatch():

    result = successful_probe(
        TLS12,
        "ECDHE-RSA-AES128-GCM-SHA256",
    )

    finding = assess_cipher_probe(
        TLS12,
        CIPHER12,
        result,
    )

    assert finding.outcome is (
        CipherOutcome.CIPHER_MISMATCH
    )


def test_probe_protocol_mismatch():

    result = successful_probe(
        TLS12,
        CIPHER12,
    )

    finding = assess_cipher_probe(
        TLS13,
        CIPHER13,
        result,
    )

    assert finding.outcome is (
        CipherOutcome.PROTOCOL_MISMATCH
    )


def test_unknown_cipher_not_exposed():

    result = successful_probe(
        cipher="UNEXPECTED_PRIVATE_MARKER"
    )

    finding = assess_cipher_probe(
        TLS13,
        CIPHER13,
        result,
    )

    assert finding.outcome is (
        CipherOutcome.CIPHER_MISMATCH
    )

    assert "UNEXPECTED_PRIVATE_MARKER" not in (
        json.dumps(finding.to_dict())
    )


# ==========================================
# 4. Execution Failures
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "status, expected",
    [
        (
            TLSProbeStatus.TIMEOUT,
            CipherOutcome.TIMEOUT,
        ),
        (
            TLSProbeStatus.OUTPUT_LIMIT,
            CipherOutcome.OUTPUT_LIMIT,
        ),
        (
            TLSProbeStatus.EXECUTION_FAILED,
            CipherOutcome.EXECUTION_FAILED,
        ),
    ],
)
def test_execution_failure(status, expected):

    result = TLSProbeResult(
        protocol=TLS13,
        status=status,
    )

    finding = assess_cipher_probe(
        TLS13,
        CIPHER13,
        result,
    )

    assert finding.outcome is expected

    assert not finding.negotiation_confirmed

    assert finding.forward_secrecy is (
        ForwardSecrecy.UNKNOWN
    )


# ==========================================
# 5. Handshake Failure Classification
# 5 tests
# ==========================================

@pytest.mark.parametrize(
    "diagnostic, expected",
    [
        (
            b"certificate verify failed",
            CipherOutcome.CERTIFICATE_ERROR,
        ),
        (
            b"tlsv1 alert protocol version",
            CipherOutcome.PROTOCOL_REJECTED,
        ),
        (
            b"Connection refused",
            CipherOutcome.CONNECTION_ERROR,
        ),
        (
            b"no shared cipher",
            CipherOutcome.INCONCLUSIVE,
        ),
        (
            b"handshake failure",
            CipherOutcome.INCONCLUSIVE,
        ),
    ],
)
def test_handshake_failure(
    diagnostic,
    expected,
):

    result = TLSProbeResult(
        protocol=TLS13,
        status=TLSProbeStatus.NONZERO_EXIT,
        returncode=1,
        diagnostic_output=diagnostic,
    )

    finding = assess_cipher_probe(
        TLS13,
        CIPHER13,
        result,
    )

    assert finding.outcome is expected

    assert not finding.negotiation_confirmed


# ==========================================
# 6. Insufficient Evidence
# 3 tests
# ==========================================

def test_verification_not_confirmed():

    result = successful_probe(
        verification="FAILED"
    )

    finding = assess_cipher_probe(
        TLS13,
        CIPHER13,
        result,
    )

    assert not finding.negotiation_confirmed

    assert finding.negotiated_cipher is None


def test_empty_diagnostics():

    result = TLSProbeResult(
        protocol=TLS13,
        status=TLSProbeStatus.COMPLETED,
        returncode=0,
        diagnostic_output=b"",
    )

    finding = assess_cipher_probe(
        TLS13,
        CIPHER13,
        result,
    )

    assert finding.outcome is (
        CipherOutcome.INCONCLUSIVE
    )


def test_exit_code_alone_not_sufficient():

    result = TLSProbeResult(
        protocol=TLS13,
        status=TLSProbeStatus.COMPLETED,
        returncode=0,
        diagnostic_output=b"CONNECTED",
    )

    finding = assess_cipher_probe(
        TLS13,
        CIPHER13,
        result,
    )

    assert not finding.negotiation_confirmed


# ==========================================
# 7. Not-Tested Findings
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "reason",
    list(NotTestedReason),
)
def test_not_tested_reason(reason):

    finding = build_not_tested_finding(
        TLS13,
        CIPHER13,
        reason,
    )

    assert finding.outcome is (
        CipherOutcome.NOT_TESTED
    )

    assert finding.reason_code == reason.value

    assert not finding.negotiation_confirmed

    assert finding.negotiated_cipher is None

    assert finding.duration_seconds is None


# ==========================================
# 8. Input Validation
# 2 tests
# ==========================================

def test_unapproved_cipher_rejected():

    with pytest.raises(CipherPolicyError):

        assess_cipher_probe(
            TLS13,
            "ALL",
            successful_probe(),
        )


def test_invalid_probe_result():

    with pytest.raises(CipherIntelligenceError):

        assess_cipher_probe(
            TLS13,
            CIPHER13,
            None,
        )


# ==========================================
# 9. Privacy-Safe Serialization
# 1 test
# ==========================================

def test_safe_serialization():

    result = successful_probe(
        extra=(
            "Peer certificate: PRIVATE_MARKER\n"
            "Unknown diagnostic: INTERNAL_MARKER\n"
        )
    )

    finding = assess_cipher_probe(
        TLS13,
        CIPHER13,
        result,
    )

    assert finding.negotiation_confirmed

    data = finding.to_dict()

    serialized = json.dumps(data)

    assert "PRIVATE_MARKER" not in serialized

    assert "INTERNAL_MARKER" not in serialized

    assert "diagnostic_output" not in data

    assert "stdout" not in data

    assert "stderr" not in data

    assert data["negotiation_confirmed"] is True
