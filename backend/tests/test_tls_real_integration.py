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

from app.services.tls_probe_executor import (
    TLSProtocol,
    get_ca_bundle,
    validate_ca_bundle,
)

from tests.local_tls_runtime import (
    create_test_certificate,
    run_scenario,
)


# ==========================================
# 1. Real TLS Integration Fixture
# ==========================================

@pytest.fixture(scope="module")
def runtime_results():

    binary = validate_openssl_binary(
        settings.openssl_binary
    )

    public_ca_bundle = validate_ca_bundle(
        get_ca_bundle()
    )

    scenarios = [
        {
            "name": "TLS12_CLASSICAL",
            "protocol": TLSProtocol.TLS12,
            "group": "X25519",
        },
        {
            "name": "TLS13_CLASSICAL",
            "protocol": TLSProtocol.TLS13,
            "group": "X25519",
        },
        {
            "name": "TLS13_HYBRID_PQC",
            "protocol": TLSProtocol.TLS13,
            "group": "X25519MLKEM768",
        },
        {
            "name": "HOSTNAME_MISMATCH",
            "protocol": TLSProtocol.TLS13,
            "verify_hostname": "wrong.tls-lab.test",
        },
        {
            "name": "UNTRUSTED_CERTIFICATE",
            "protocol": TLSProtocol.TLS13,
            "trust_bundle": public_ca_bundle,
        },
        {
            "name": "PROTOCOL_VERSION_MISMATCH",
            "protocol": TLSProtocol.TLS13,
            "server_protocol": TLSProtocol.TLS12,
        },
    ]

    results = {}

    with tempfile.TemporaryDirectory(
        prefix="tls-lab-integration-"
    ) as temporary_directory:

        directory = Path(temporary_directory)

        certificate, private_key = (
            create_test_certificate(
                binary,
                directory,
            )
        )

        for scenario in scenarios:

            result = run_scenario(
                binary,
                certificate,
                private_key,
                **scenario,
            )

            results[scenario["name"]] = result

    # Certificate and key files should have
    # been removed before tests consume results.
    assert not directory.exists()

    return results


SUCCESSFUL_SCENARIOS = (
    "TLS12_CLASSICAL",
    "TLS13_CLASSICAL",
    "TLS13_HYBRID_PQC",
)


# ==========================================
# 2. Real Successful Handshakes
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario, protocol, group",
    [
        (
            "TLS12_CLASSICAL",
            "TLSv1.2",
            "X25519",
        ),
        (
            "TLS13_CLASSICAL",
            "TLSv1.3",
            "X25519",
        ),
        (
            "TLS13_HYBRID_PQC",
            "TLSv1.3",
            "X25519MLKEM768",
        ),
    ],
)
def test_real_tls_negotiation(
    runtime_results,
    scenario,
    protocol,
    group,
):

    result = runtime_results[scenario]

    metadata = result["metadata"]

    assert result["returncode"] == 0

    assert metadata["outcome"] == "NEGOTIATED"

    assert metadata["negotiation_confirmed"]

    assert metadata["requested_protocol"] == protocol

    assert metadata["negotiated_protocol"] == protocol

    assert metadata["key_exchange_group"] == group

    assert metadata["cipher_suite"]


# ==========================================
# 3. Real Certificate Verification Failures
# 2 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario",
    [
        "HOSTNAME_MISMATCH",
        "UNTRUSTED_CERTIFICATE",
    ],
)
def test_real_certificate_failure(
    runtime_results,
    scenario,
):

    result = runtime_results[scenario]

    metadata = result["metadata"]

    assert result["returncode"] != 0

    assert metadata["outcome"] == (
        "CERTIFICATE_ERROR"
    )

    assert metadata["certificate_verification"] == (
        "FAILED"
    )

    assert not metadata["negotiation_confirmed"]

    assert metadata["reason_code"] == (
        "CERTIFICATE_VERIFICATION_FAILED"
    )

    assert metadata["negotiated_protocol"] is None


# ==========================================
# 4. Real Protocol Rejection
# 1 test
# ==========================================

def test_real_protocol_rejection(runtime_results):

    result = runtime_results[
        "PROTOCOL_VERSION_MISMATCH"
    ]

    metadata = result["metadata"]

    assert result["returncode"] != 0

    assert metadata["outcome"] == (
        "PROTOCOL_REJECTED"
    )

    assert metadata["reason_code"] == (
        "PROTOCOL_VERSION_ALERT"
    )

    assert not metadata["negotiation_confirmed"]


# ==========================================
# 5. Actual Authentication Metadata
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario",
    SUCCESSFUL_SCENARIOS,
)
def test_real_signature_scheme(
    runtime_results,
    scenario,
):

    metadata = runtime_results[scenario]["metadata"]

    assert metadata["signature_type"] == (
        "rsa_pss_rsae_sha256"
    )

    assert metadata["authentication_hash"] == (
        "SHA256"
    )


# ==========================================
# 6. Actual Certificate Verification
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario",
    SUCCESSFUL_SCENARIOS,
)
def test_real_certificate_verified(
    runtime_results,
    scenario,
):

    metadata = runtime_results[scenario]["metadata"]

    assert metadata["certificate_verification"] == (
        "VERIFIED"
    )

    assert metadata["reason_code"] is None


# ==========================================
# 7. Privacy and Serialization
# 2 tests
# ==========================================

def test_real_metadata_serialization(
    runtime_results,
):

    encoded = json.dumps(runtime_results)

    decoded = json.loads(encoded)

    assert len(decoded) == 6

    assert decoded[
        "TLS13_HYBRID_PQC"
    ]["metadata"]["key_exchange_group"] == (
        "X25519MLKEM768"
    )


def test_real_metadata_privacy(runtime_results):

    encoded = json.dumps(runtime_results)

    prohibited = (
        "diagnostic_output",
        "BEGIN PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
        "BEGIN CERTIFICATE",
        "CONNECTION ESTABLISHED",
        "CLIENT_RANDOM",
        "CLIENT_TRAFFIC_SECRET",
        "SERVER_TRAFFIC_SECRET",
        "Master-Key",
        "Resumption PSK",
        "server-key.pem",
        "tls-lab.test",
    )

    for value in prohibited:

        assert value not in encoded


# ==========================================
# 8. Production Destination Restrictions
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
    ],
)
def test_production_restricted_addresses(address):

    assert not is_public_ip(address)
