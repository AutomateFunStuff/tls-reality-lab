import json

from dataclasses import FrozenInstanceError

import pytest

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
)

from app.services.tls_probe_parser import (
    HandshakeOutcome,
    CertificateVerification,
    parse_tls_probe,
)


TLS13_OUTPUT = (
    "CONNECTION ESTABLISHED\n"
    "Protocol version: TLSv1.3\n"
    "Ciphersuite: TLS_AES_256_GCM_SHA384\n"
    "Peer certificate: CN=www.example.com\n"
    "Hash used: SHA256\n"
    "Signature type: RSA-PSS\n"
    "Verification: OK\n"
    "Negotiated TLS1.3 group: X25519MLKEM768\n"
)


TLS12_OUTPUT = (
    "CONNECTION ESTABLISHED\n"
    "Protocol version: TLSv1.2\n"
    "Ciphersuite: ECDHE-RSA-AES256-GCM-SHA384\n"
    "Hash used: SHA256\n"
    "Signature type: RSA\n"
    "Verification: OK\n"
    "Server Temp Key: X25519, 253 bits\n"
)


def make_probe(
    output=TLS13_OUTPUT,
    *,
    protocol=TLSProtocol.TLS13,
    status=TLSProbeStatus.COMPLETED,
    returncode=0,
):

    if isinstance(output, str):

        output = output.encode()

    return TLSProbeResult(
        protocol=protocol,
        status=status,
        returncode=returncode,
        duration_seconds=0.25,
        diagnostic_output=output,
    )


# ==========================================
# 1. Successful negotiation - 8 tests
# ==========================================

@pytest.mark.parametrize(
    "field, expected",
    [
        ("requested_protocol", "TLSv1.3"),
        ("negotiated_protocol", "TLSv1.3"),
        ("cipher_suite", "TLS_AES_256_GCM_SHA384"),
        ("key_exchange_group", "X25519MLKEM768"),
        ("signature_type", "RSA-PSS"),
        ("authentication_hash", "SHA256"),
        (
            "certificate_verification",
            CertificateVerification.VERIFIED,
        ),
        ("outcome", HandshakeOutcome.NEGOTIATED),
    ],
)
def test_tls13_metadata(field, expected):

    metadata = parse_tls_probe(make_probe())

    assert getattr(metadata, field) == expected

    assert metadata.negotiation_confirmed


# ==========================================
# 2. TLS 1.2 and optional fields - 5 tests
# ==========================================

def test_tls12_negotiation():

    metadata = parse_tls_probe(
        make_probe(
            TLS12_OUTPUT,
            protocol=TLSProtocol.TLS12,
        )
    )

    assert metadata.negotiated_protocol == "TLSv1.2"

    assert metadata.outcome is (
        HandshakeOutcome.NEGOTIATED
    )


def test_tls12_group():

    metadata = parse_tls_probe(
        make_probe(
            TLS12_OUTPUT,
            protocol=TLSProtocol.TLS12,
        )
    )

    assert metadata.key_exchange_group == "X25519"


def test_tls12_ecdh_group():

    output = TLS12_OUTPUT.replace(
        "X25519, 253 bits",
        "ECDH, prime256v1, 256 bits",
    )

    metadata = parse_tls_probe(
        make_probe(
            output,
            protocol=TLSProtocol.TLS12,
        )
    )

    assert metadata.key_exchange_group == "prime256v1"


def test_optional_group_missing():

    output = TLS13_OUTPUT.replace(
        "Negotiated TLS1.3 group: X25519MLKEM768\n",
        "",
    )

    metadata = parse_tls_probe(make_probe(output))

    assert metadata.negotiation_confirmed

    assert metadata.key_exchange_group is None


def test_optional_authentication_missing():

    output = TLS13_OUTPUT.replace(
        "Signature type: RSA-PSS\n",
        "",
    ).replace(
        "Hash used: SHA256\n",
        "",
    )

    metadata = parse_tls_probe(make_probe(output))

    assert metadata.negotiation_confirmed

    assert metadata.signature_type is None

    assert metadata.authentication_hash is None


# ==========================================
# 3. Execution failures - 3 tests
# ==========================================

@pytest.mark.parametrize(
    "status, expected",
    [
        (
            TLSProbeStatus.TIMEOUT,
            HandshakeOutcome.TIMEOUT,
        ),
        (
            TLSProbeStatus.OUTPUT_LIMIT,
            HandshakeOutcome.OUTPUT_LIMIT,
        ),
        (
            TLSProbeStatus.EXECUTION_FAILED,
            HandshakeOutcome.EXECUTION_FAILED,
        ),
    ],
)
def test_execution_failure(status, expected):

    metadata = parse_tls_probe(
        make_probe(
            b"",
            status=status,
            returncode=None,
        )
    )

    assert metadata.outcome is expected

    assert not metadata.negotiation_confirmed


# ==========================================
# 4. Handshake failure evidence - 8 tests
# ==========================================

@pytest.mark.parametrize(
    "diagnostic, expected",
    [
        (
            "certificate verify failed",
            HandshakeOutcome.CERTIFICATE_ERROR,
        ),
        (
            "verify error:num=62:hostname mismatch",
            HandshakeOutcome.CERTIFICATE_ERROR,
        ),
        (
            "Verification error: certificate expired",
            HandshakeOutcome.CERTIFICATE_ERROR,
        ),
        (
            "tlsv1 alert protocol version",
            HandshakeOutcome.PROTOCOL_REJECTED,
        ),
        (
            "Connection refused",
            HandshakeOutcome.CONNECTION_ERROR,
        ),
        (
            "Network is unreachable",
            HandshakeOutcome.CONNECTION_ERROR,
        ),
        (
            "No route to host",
            HandshakeOutcome.CONNECTION_ERROR,
        ),
        (
            "sslv3 alert handshake failure",
            HandshakeOutcome.INCONCLUSIVE,
        ),
    ],
)
def test_handshake_failure(diagnostic, expected):

    metadata = parse_tls_probe(
        make_probe(
            diagnostic,
            status=TLSProbeStatus.NONZERO_EXIT,
            returncode=1,
        )
    )

    assert metadata.outcome is expected

    assert not metadata.negotiation_confirmed


# ==========================================
# 5. Missing or contradictory evidence - 8 tests
# ==========================================

@pytest.mark.parametrize(
    "output",
    [
        TLS13_OUTPUT.replace(
            "CONNECTION ESTABLISHED\n", ""
        ),

        TLS13_OUTPUT.replace(
            "Protocol version: TLSv1.3\n", ""
        ),

        TLS13_OUTPUT.replace(
            "TLSv1.3", "TLSv1.2"
        ),

        TLS13_OUTPUT.replace(
            "Ciphersuite: TLS_AES_256_GCM_SHA384\n",
            "",
        ),

        TLS13_OUTPUT.replace(
            "Verification: OK\n", ""
        ),

        TLS13_OUTPUT.replace(
            "TLS_AES_256_GCM_SHA384", "NONE"
        ),

        TLS13_OUTPUT + (
            "Protocol version: TLSv1.2\n"
        ),

        TLS13_OUTPUT + (
            "Ciphersuite: TLS_AES_128_GCM_SHA256\n"
        ),
    ],
)
def test_insufficient_evidence(output):

    metadata = parse_tls_probe(make_probe(output))

    assert metadata.outcome is (
        HandshakeOutcome.INCONCLUSIVE
    )

    assert not metadata.negotiation_confirmed


# ==========================================
# 6. Security and privacy - 8 tests
# ==========================================

@pytest.mark.parametrize(
    "output",
    [
        b"",
        b"\xff\xfe",
        b"A" * 65537,
        TLS13_OUTPUT.encode() + b"\x00",
    ],
)
def test_invalid_diagnostic_output(output):

    metadata = parse_tls_probe(make_probe(output))

    assert metadata.outcome is (
        HandshakeOutcome.INCONCLUSIVE
    )


def test_raw_diagnostics_not_serialized():

    output = TLS13_OUTPUT + (
        "Unrecognized field: private-test-value\n"
    )

    metadata = parse_tls_probe(make_probe(output))

    encoded = json.dumps(metadata.to_dict())

    assert "private-test-value" not in encoded

    assert "Peer certificate" not in encoded

    assert "www.example.com" not in encoded

    assert "diagnostic_output" not in encoded


def test_certificate_error_takes_precedence():

    output = TLS13_OUTPUT + (
        "verify error:num=62:hostname mismatch\n"
    )

    metadata = parse_tls_probe(make_probe(output))

    assert metadata.outcome is (
        HandshakeOutcome.CERTIFICATE_ERROR
    )

    assert metadata.certificate_verification is (
        CertificateVerification.FAILED
    )


def test_nonzero_exit_not_successful():

    metadata = parse_tls_probe(
        make_probe(
            TLS13_OUTPUT,
            status=TLSProbeStatus.NONZERO_EXIT,
            returncode=1,
        )
    )

    assert not metadata.negotiation_confirmed


def test_metadata_immutable():

    metadata = parse_tls_probe(make_probe())

    with pytest.raises(FrozenInstanceError):

        metadata.cipher_suite = "MODIFIED"
