import json
import tempfile

from pathlib import Path

import pytest

from app.core.config import settings

from app.security.ip_validator import (
    is_public_ip,
)

from app.services.openssl_executor import (
    validate_openssl_binary,
)

from tests.local_cipher_runtime import (
    MATCHING_SCENARIOS,
    run_all_cipher_scenarios,
)


# ==========================================
# 1. Real Runtime Fixture
# ==========================================

@pytest.fixture(scope="module")
def cipher_runtime_results():

    binary = validate_openssl_binary(
        settings.openssl_binary
    )

    from tests.local_tls_runtime import (
        create_test_certificate,
    )

    with tempfile.TemporaryDirectory(
        prefix="tls-cipher-integration-"
    ) as directory:

        temporary_path = Path(directory)

        certificate, private_key = (
            create_test_certificate(
                binary,
                temporary_path,
            )
        )

        results = run_all_cipher_scenarios(
            binary,
            certificate,
            private_key,
        )

    assert not temporary_path.exists()

    assert len(results) == 10

    indexed_results = {
        item["scenario"]: item
        for item in results
    }

    assert len(indexed_results) == 10

    return indexed_results


# ==========================================
# 2. Successful Real Negotiations
# 7 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario, protocol, cipher",
    MATCHING_SCENARIOS,
)
def test_real_cipher_negotiation(
    cipher_runtime_results,
    scenario,
    protocol,
    cipher,
):

    result = cipher_runtime_results[scenario]

    finding = result["finding"]

    assert result["returncode"] == 0

    assert finding["outcome"] == "NEGOTIATED"

    assert finding["negotiation_confirmed"] is True

    assert finding["requested_protocol"] == (
        protocol.value
    )

    assert finding["negotiated_protocol"] == (
        protocol.value
    )

    assert finding["requested_cipher"] == cipher

    assert finding["negotiated_cipher"] == cipher

    assert finding["reason_code"] is None


# ==========================================
# 3. Certificate Verification
# 7 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario, protocol, cipher",
    MATCHING_SCENARIOS,
)
def test_real_certificate_verification(
    cipher_runtime_results,
    scenario,
    protocol,
    cipher,
):

    finding = (
        cipher_runtime_results[scenario]["finding"]
    )

    assert finding["certificate_verification"] == (
        "VERIFIED"
    )

    assert finding["negotiation_confirmed"] is True


# ==========================================
# 4. Forward Secrecy Intelligence
# 7 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario, expected",
    [
        (
            "TLS13_AES256",
            "NEGOTIATION_DEPENDENT",
        ),
        (
            "TLS13_AES128",
            "NEGOTIATION_DEPENDENT",
        ),
        (
            "TLS13_CHACHA20",
            "NEGOTIATION_DEPENDENT",
        ),
        (
            "TLS12_ECDHE_AES256",
            "EPHEMERAL_KEY_EXCHANGE",
        ),
        (
            "TLS12_ECDHE_AES128",
            "EPHEMERAL_KEY_EXCHANGE",
        ),
        (
            "TLS12_ECDHE_CHACHA20",
            "EPHEMERAL_KEY_EXCHANGE",
        ),
        (
            "TLS12_STATIC_RSA",
            "NOT_PROVIDED",
        ),
    ],
)
def test_real_forward_secrecy(
    cipher_runtime_results,
    scenario,
    expected,
):

    finding = (
        cipher_runtime_results[scenario]["finding"]
    )

    assert finding["forward_secrecy"] == expected

    assert finding["negotiation_confirmed"] is True


# ==========================================
# 5. Cipher Security Profiles
# 7 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario, expected",
    [
        (
            "TLS13_AES256",
            "MODERN_AEAD",
        ),
        (
            "TLS13_AES128",
            "MODERN_AEAD",
        ),
        (
            "TLS13_CHACHA20",
            "MODERN_AEAD",
        ),
        (
            "TLS12_ECDHE_AES256",
            "EPHEMERAL_AEAD",
        ),
        (
            "TLS12_ECDHE_AES128",
            "EPHEMERAL_AEAD",
        ),
        (
            "TLS12_ECDHE_CHACHA20",
            "EPHEMERAL_AEAD",
        ),
        (
            "TLS12_STATIC_RSA",
            "LEGACY_STATIC_RSA",
        ),
    ],
)
def test_real_security_profile(
    cipher_runtime_results,
    scenario,
    expected,
):

    finding = (
        cipher_runtime_results[scenario]["finding"]
    )

    assert finding["security_profile"] == expected


# ==========================================
# 6. Incompatible Cipher Rejection
# 2 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario",
    [
        "TLS13_INCOMPATIBLE_CIPHER",
        "TLS12_INCOMPATIBLE_CIPHER",
    ],
)
def test_incompatible_cipher(
    cipher_runtime_results,
    scenario,
):

    result = cipher_runtime_results[scenario]

    finding = result["finding"]

    assert result["returncode"] is not None

    assert result["returncode"] != 0

    assert result["server_cipher"] != (
        result["client_cipher"]
    )

    assert finding["outcome"] == "INCONCLUSIVE"

    assert finding["negotiation_confirmed"] is False

    assert finding["negotiated_cipher"] is None

    assert finding["negotiated_protocol"] is None

    assert finding["certificate_verification"] == (
        "UNKNOWN"
    )

    assert finding["forward_secrecy"] == "UNKNOWN"

    assert finding["reason_code"] == (
        "HANDSHAKE_NOT_CONFIRMED"
    )


# ==========================================
# 7. Certificate Hostname Rejection
# 1 test
# ==========================================

def test_real_hostname_mismatch(
    cipher_runtime_results,
):

    result = cipher_runtime_results[
        "TLS13_HOSTNAME_MISMATCH"
    ]

    finding = result["finding"]

    assert result["returncode"] is not None

    assert result["returncode"] != 0

    assert finding["outcome"] == (
        "CERTIFICATE_ERROR"
    )

    assert finding["certificate_verification"] == (
        "FAILED"
    )

    assert finding["negotiation_confirmed"] is False

    assert finding["negotiated_cipher"] is None

    assert finding["negotiated_protocol"] is None

    assert finding["reason_code"] == (
        "CERTIFICATE_VERIFICATION_FAILED"
    )


# ==========================================
# 8. Runtime Report Integrity
# 3 tests
# ==========================================

def test_real_scenario_count(
    cipher_runtime_results,
):

    assert len(cipher_runtime_results) == 10

    confirmed = sum(
        item["finding"]["negotiation_confirmed"]
        for item in cipher_runtime_results.values()
    )

    assert confirmed == 7


def test_real_probe_durations(
    cipher_runtime_results,
):

    for result in cipher_runtime_results.values():

        duration = result["finding"][
            "duration_seconds"
        ]

        assert duration is not None

        assert duration > 0


def test_real_report_serialization(
    cipher_runtime_results,
):

    serialized = json.dumps(
        cipher_runtime_results,
        allow_nan=False,
    )

    restored = json.loads(serialized)

    assert restored == cipher_runtime_results

    expected_fields = {
        "requested_protocol",
        "requested_cipher",
        "security_profile",
        "outcome",
        "negotiated_protocol",
        "negotiated_cipher",
        "certificate_verification",
        "forward_secrecy",
        "duration_seconds",
        "reason_code",
        "negotiation_confirmed",
    }

    for result in restored.values():

        assert set(
            result["finding"]
        ) == expected_fields


# ==========================================
# 9. Privacy-Safe Report
# 2 tests
# ==========================================

def test_no_session_secrets(
    cipher_runtime_results,
):

    serialized = json.dumps(
        cipher_runtime_results
    )

    forbidden_markers = (
        "CLIENT_RANDOM",
        "TRAFFIC_SECRET",
        "Master-Key",
        "Resumption PSK",
        "BEGIN PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
        "BEGIN CERTIFICATE",
        "diagnostic_output",
    )

    for marker in forbidden_markers:

        assert marker not in serialized


def test_no_raw_runtime_diagnostics(
    cipher_runtime_results,
):

    serialized = json.dumps(
        cipher_runtime_results
    )

    forbidden_markers = (
        "CONNECTION ESTABLISHED",
        "Peer certificate:",
        "Server Temp Key:",
        "Peer Temp Key:",
        "server-key.pem",
        "server-cert.pem",
        "tls-lab.test",
        "stdout",
        "stderr",
    )

    for marker in forbidden_markers:

        assert marker not in serialized


# ==========================================
# 10. Production Destination Isolation
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "::1",
        "192.168.1.1",
        "169.254.169.254",
    ],
)
def test_production_private_ip_blocked(address):

    assert is_public_ip(address) is False
