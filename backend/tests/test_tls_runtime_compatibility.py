import pytest

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
)

from app.services.tls_probe_parser import (
    HandshakeOutcome,
    parse_tls_probe,
)


def make_probe(
    group_line,
    protocol=TLSProtocol.TLS13,
):

    cipher = (
        "TLS_AES_256_GCM_SHA384"
        if protocol is TLSProtocol.TLS13
        else "ECDHE-RSA-AES256-GCM-SHA384"
    )

    output = (
        "CONNECTION ESTABLISHED\n"
        f"Protocol version: {protocol.value}\n"
        f"Ciphersuite: {cipher}\n"
        "Hash used: SHA256\n"
        "Signature type: rsa_pss_rsae_sha256\n"
        "Verification: OK\n"
        f"{group_line}\n"
    )

    return TLSProbeResult(
        protocol=protocol,
        status=TLSProbeStatus.COMPLETED,
        returncode=0,
        duration_seconds=0.015,
        diagnostic_output=output.encode(),
    )


# ==========================================
# 1. Temporary key label compatibility
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "label, value, expected",
    [
        (
            "Server Temp Key",
            "X25519, 253 bits",
            "X25519",
        ),
        (
            "Peer Temp Key",
            "X25519, 253 bits",
            "X25519",
        ),
        (
            "Server Temp Key",
            "ECDH, prime256v1, 256 bits",
            "prime256v1",
        ),
        (
            "Peer Temp Key",
            "ECDH, prime256v1, 256 bits",
            "prime256v1",
        ),
        (
            "Peer Temp Key",
            "X448, 448 bits",
            "X448",
        ),
        (
            "Peer Temp Key",
            "ECDH, secp384r1, 384 bits",
            "secp384r1",
        ),
    ],
)
def test_temporary_key_labels(
    label,
    value,
    expected,
):

    metadata = parse_tls_probe(
        make_probe(f"{label}: {value}")
    )

    assert metadata.negotiation_confirmed

    assert metadata.key_exchange_group == expected


# ==========================================
# 2. TLS 1.2 runtime compatibility
# 1 test
# ==========================================

def test_tls12_peer_temp_key():

    metadata = parse_tls_probe(
        make_probe(
            "Peer Temp Key: X25519, 253 bits",
            protocol=TLSProtocol.TLS12,
        )
    )

    assert metadata.negotiated_protocol == "TLSv1.2"

    assert metadata.key_exchange_group == "X25519"


# ==========================================
# 3. Hybrid group compatibility
# 1 test
# ==========================================

def test_hybrid_group_preserved():

    metadata = parse_tls_probe(
        make_probe(
            "Negotiated TLS1.3 group: X25519MLKEM768"
        )
    )

    assert metadata.negotiation_confirmed

    assert metadata.key_exchange_group == (
        "X25519MLKEM768"
    )


# ==========================================
# 4. Signature scheme compatibility
# 1 test
# ==========================================

def test_runtime_signature_scheme():

    metadata = parse_tls_probe(
        make_probe(
            "Peer Temp Key: X25519, 253 bits"
        )
    )

    assert metadata.signature_type == (
        "rsa_pss_rsae_sha256"
    )

    assert metadata.authentication_hash == "SHA256"


# ==========================================
# 5. Contradictory group evidence
# 1 test
# ==========================================

def test_conflicting_group_labels():

    metadata = parse_tls_probe(
        make_probe(
            "Peer Temp Key: X25519, 253 bits\n"
            "Server Temp Key: X448, 448 bits"
        )
    )

    assert metadata.outcome is (
        HandshakeOutcome.INCONCLUSIVE
    )

    assert metadata.key_exchange_group is None
