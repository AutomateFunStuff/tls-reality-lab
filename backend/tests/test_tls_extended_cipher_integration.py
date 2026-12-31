import json
import math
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

from tests.local_extended_cipher_runtime import (
    ECDSA_SCENARIOS,
    DHE_SCENARIOS,
    run_extended_cipher_scenarios,
)


# ==========================================
# 1. Integration Scenario Registry
# ==========================================

POSITIVE_SCENARIOS = (
    tuple(
        (name, cipher, "ECDSA")
        for name, cipher in ECDSA_SCENARIOS
    )
    +
    tuple(
        (name, cipher, "RSA")
        for name, cipher in DHE_SCENARIOS
    )
)


NEGATIVE_SCENARIOS = (
    "ECDSA_CLIENT_RSA_SERVER",
    "RSA_CLIENT_ECDSA_SERVER",
)


# ==========================================
# 2. Real Runtime Fixture
# ==========================================

@pytest.fixture(scope="module")
def extended_runtime_results():

    binary = validate_openssl_binary(
        settings.openssl_binary
    )

    with tempfile.TemporaryDirectory(
        prefix="tls-extended-integration-"
    ) as directory:

        temporary_path = Path(directory)

        results = run_extended_cipher_scenarios(
            binary,
            temporary_path,
        )

    assert not temporary_path.exists()

    assert len(results) == 7

    indexed = {
        result["scenario"]: result
        for result in results
    }

    assert len(indexed) == 7

    return indexed


# ==========================================
# 3. Successful Negotiation
# 5 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario, cipher, family",
    POSITIVE_SCENARIOS,
)
def test_extended_real_negotiation(
    extended_runtime_results,
    scenario,
    cipher,
    family,
):

    result = extended_runtime_results[scenario]

    finding = result["finding"]

    assert result["returncode"] == 0

    assert finding["outcome"] == "NEGOTIATED"

    assert finding["negotiation_confirmed"] is True

    assert finding["reason_code"] is None


# ==========================================
# 4. Exact Cipher and Protocol Matching
# 5 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario, cipher, family",
    POSITIVE_SCENARIOS,
)
def test_extended_exact_cipher(
    extended_runtime_results,
    scenario,
    cipher,
    family,
):

    result = extended_runtime_results[scenario]

    finding = result["finding"]

    assert result["server_cipher"] == cipher

    assert result["client_cipher"] == cipher

    assert finding["requested_cipher"] == cipher

    assert finding["negotiated_cipher"] == cipher

    assert finding["requested_protocol"] == (
        "TLSv1.2"
    )

    assert finding["negotiated_protocol"] == (
        "TLSv1.2"
    )


# ==========================================
# 5. Certificate Verification
# 5 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario, cipher, family",
    POSITIVE_SCENARIOS,
)
def test_extended_certificate_verification(
    extended_runtime_results,
    scenario,
    cipher,
    family,
):

    finding = extended_runtime_results[
        scenario
    ]["finding"]

    assert finding["certificate_verification"] == (
        "VERIFIED"
    )

    assert finding["negotiation_confirmed"] is True


# ==========================================
# 6. Forward Secrecy
# 5 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario, cipher, family",
    POSITIVE_SCENARIOS,
)
def test_extended_forward_secrecy(
    extended_runtime_results,
    scenario,
    cipher,
    family,
):

    finding = extended_runtime_results[
        scenario
    ]["finding"]

    assert finding["forward_secrecy"] == (
        "EPHEMERAL_KEY_EXCHANGE"
    )

    assert finding["negotiation_confirmed"] is True


# ==========================================
# 7. Security Profile
# 5 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario, cipher, family",
    POSITIVE_SCENARIOS,
)
def test_extended_security_profile(
    extended_runtime_results,
    scenario,
    cipher,
    family,
):

    finding = extended_runtime_results[
        scenario
    ]["finding"]

    assert finding["security_profile"] == (
        "EPHEMERAL_AEAD"
    )


# ==========================================
# 8. Configured Certificate Family
# 5 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario, cipher, family",
    POSITIVE_SCENARIOS,
)
def test_extended_certificate_family(
    extended_runtime_results,
    scenario,
    cipher,
    family,
):

    result = extended_runtime_results[scenario]

    assert result["server_certificate_family"] == (
        family
    )

    assert cipher.startswith(
        "ECDHE-ECDSA-"
        if family == "ECDSA"
        else "DHE-RSA-"
    )


# ==========================================
# 9. Authentication Incompatibility
# 2 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario",
    NEGATIVE_SCENARIOS,
)
def test_extended_authentication_failure(
    extended_runtime_results,
    scenario,
):

    result = extended_runtime_results[scenario]

    finding = result["finding"]

    assert result["returncode"] is not None

    assert result["returncode"] != 0

    assert finding["outcome"] == "INCONCLUSIVE"

    assert finding["negotiation_confirmed"] is False

    assert finding["negotiated_protocol"] is None

    assert finding["negotiated_cipher"] is None

    assert finding["certificate_verification"] == (
        "UNKNOWN"
    )

    assert finding["forward_secrecy"] == "UNKNOWN"

    assert finding["reason_code"] == (
        "HANDSHAKE_NOT_CONFIRMED"
    )


# ==========================================
# 10. Runtime Report Integrity
# 3 tests
# ==========================================

def test_extended_scenario_count(
    extended_runtime_results,
):

    assert len(extended_runtime_results) == 7

    confirmed = sum(
        result["finding"]["negotiation_confirmed"]
        for result in extended_runtime_results.values()
    )

    assert confirmed == 5

    expected_names = {
        name
        for name, cipher, family in POSITIVE_SCENARIOS
    } | set(NEGATIVE_SCENARIOS)

    assert set(extended_runtime_results) == (
        expected_names
    )


def test_extended_probe_duration(
    extended_runtime_results,
):

    for result in extended_runtime_results.values():

        duration = result["finding"][
            "duration_seconds"
        ]

        assert duration is not None

        assert math.isfinite(duration)

        assert duration > 0


def test_extended_serialization(
    extended_runtime_results,
):

    serialized = json.dumps(
        extended_runtime_results,
        allow_nan=False,
    )

    assert json.loads(serialized) == (
        extended_runtime_results
    )

    expected_finding_fields = {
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

    expected_result_fields = {
        "scenario",
        "server_cipher",
        "client_cipher",
        "returncode",
        "finding",
        "server_certificate_family",
    }

    for result in extended_runtime_results.values():

        assert set(result) == expected_result_fields

        assert set(result["finding"]) == (
            expected_finding_fields
        )


# ==========================================
# 11. Privacy-Safe Reporting
# 1 test
# ==========================================

def test_extended_report_privacy(
    extended_runtime_results,
):

    serialized = json.dumps(
        extended_runtime_results
    )

    forbidden_markers = (
        "CLIENT_RANDOM",
        "TRAFFIC_SECRET",
        "Master-Key",
        "Resumption PSK",
        "BEGIN PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
        "BEGIN EC PRIVATE KEY",
        "BEGIN CERTIFICATE",
        "diagnostic_output",
        "CONNECTION ESTABLISHED",
        "Peer certificate:",
        "server-key.pem",
        "server-cert.pem",
        "ecdsa-key.pem",
        "ecdsa-cert.pem",
        "tls-lab.test",
        "stdout",
        "stderr",
    )

    for marker in forbidden_markers:

        assert marker not in serialized


# ==========================================
# 12. Production Destination Isolation
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "169.254.169.254",
    ],
)
def test_extended_private_ip_blocked(address):

    assert is_public_ip(address) is False
