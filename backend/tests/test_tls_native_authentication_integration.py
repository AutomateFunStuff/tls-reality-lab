import math

import pytest

from tests.local_native_authentication_runtime import (
    run_all_authentication_scenarios,
)


CLASSICAL_GROUP = "X25519"

HYBRID_GROUP = "X25519MLKEM768"


EXPECTED_SCENARIOS = {
    "RSA_2048": (
        CLASSICAL_GROUP,
        "rsa_pss_rsae_sha256",
        "CLASSICAL",
        "RSA",
        "RSA-SHA256",
        "CLASSICAL_ONLY",
    ),
    "RSA_4096": (
        HYBRID_GROUP,
        "rsa_pss_rsae_sha384",
        "CLASSICAL",
        "RSA",
        "RSA-SHA256",
        "CLASSICAL_ONLY",
    ),
    "RSA_PSS": (
        HYBRID_GROUP,
        "rsa_pss_pss_sha256",
        "CLASSICAL",
        "RSA-PSS",
        "RSA-SHA256",
        "CLASSICAL_ONLY",
    ),
    "ECDSA_P256": (
        HYBRID_GROUP,
        "ecdsa_secp256r1_sha256",
        "CLASSICAL",
        "EC",
        "RSA-SHA256",
        "CLASSICAL_ONLY",
    ),
    "ECDSA_P384": (
        HYBRID_GROUP,
        "ecdsa_secp384r1_sha384",
        "CLASSICAL",
        "EC",
        "RSA-SHA256",
        "CLASSICAL_ONLY",
    ),
    "ED25519": (
        HYBRID_GROUP,
        "ed25519",
        "CLASSICAL",
        "ED25519",
        "RSA-SHA256",
        "CLASSICAL_ONLY",
    ),
    "ED448": (
        HYBRID_GROUP,
        "ed448",
        "CLASSICAL",
        "ED448",
        "RSA-SHA256",
        "CLASSICAL_ONLY",
    ),
    "ML_DSA_44": (
        HYBRID_GROUP,
        "mldsa44",
        "POST_QUANTUM",
        "ML-DSA-44",
        "ML-DSA-65",
        "PQC_ONLY",
    ),
    "ML_DSA_65": (
        HYBRID_GROUP,
        "mldsa65",
        "POST_QUANTUM",
        "ML-DSA-65",
        "ML-DSA-65",
        "PQC_ONLY",
    ),
    "ML_DSA_87": (
        HYBRID_GROUP,
        "mldsa87",
        "POST_QUANTUM",
        "ML-DSA-87",
        "ML-DSA-65",
        "PQC_ONLY",
    ),
    "MIXED_RSA_ML_DSA": (
        HYBRID_GROUP,
        "mldsa65",
        "POST_QUANTUM",
        "ML-DSA-65",
        "ML-DSA-65",
        "MIXED",
    ),
    "ML_DSA_65_CLASSICAL_EXCHANGE": (
        CLASSICAL_GROUP,
        "mldsa65",
        "POST_QUANTUM",
        "ML-DSA-65",
        "ML-DSA-65",
        "PQC_ONLY",
    ),
}


EXPECTED_REJECTIONS = {
    "UNTRUSTED_ROOT":
        "CERTIFICATE_VERIFICATION_FAILED",
    "INCOMPATIBLE_SIGNATURE":
        "NATIVE_AUTHENTICATION_FAILED",
}


APPROVED_CIPHERS = {
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
}


EXPECTED_REPORT_FIELDS = {
    "source",
    "network_scope",
    "confirmed_scenarios",
    "rejected_scenarios",
    "total_scenarios",
    "classical_authentication",
    "pqc_authentication",
    "temporary_directory_cleaned",
    "overall_pqc_readiness",
    "scenarios",
    "rejections",
}


EXPECTED_SCENARIO_FIELDS = {
    "scenario",
    "outcome",
    "protocol",
    "cipher",
    "requested_group",
    "negotiated_group",
    "server_handshake_signature",
    "authentication_classification",
    "pqc_server_authentication",
    "server_public_key",
    "server_issuer_signature",
    "peer_chain_length",
    "verified_chain_length",
    "peer_chain_algorithm_profile",
    "verified_chain_algorithm_profile",
    "certificate_verification",
    "hostname_verification",
    "fixture_identity_validation",
    "certificate_extension_validation",
    "evidence_validation",
    "session_reused",
    "native_output_bytes",
    "duration_seconds",
    "revocation_status",
    "client_authentication",
    "overall_pqc_readiness",
}


EXPECTED_REJECTION_FIELDS = {
    "scenario",
    "outcome",
    "reason_code",
    "authentication_confirmed",
    "overall_pqc_readiness",
}


# ==========================================
# 1. Shared real authentication fixture
# ==========================================

@pytest.fixture(scope="module")
def authentication_report():

    return run_all_authentication_scenarios()


@pytest.fixture(scope="module")
def confirmed_scenarios(authentication_report):

    scenarios = authentication_report["scenarios"]

    result = {
        scenario["scenario"]: scenario
        for scenario in scenarios
    }

    assert len(scenarios) == 12

    assert len(result) == 12

    assert set(result) == set(EXPECTED_SCENARIOS)

    return result


@pytest.fixture(scope="module")
def rejected_scenarios(authentication_report):

    rejections = authentication_report["rejections"]

    result = {
        rejection["scenario"]: rejection
        for rejection in rejections
    }

    assert len(rejections) == 2

    assert len(result) == 2

    assert set(result) == set(EXPECTED_REJECTIONS)

    return result


# ==========================================
# 2. Real handshake authentication
# 12 automated tests
# ==========================================

@pytest.mark.parametrize(
    "scenario_name",
    tuple(EXPECTED_SCENARIOS),
)
def test_real_tls_authentication(
    confirmed_scenarios,
    scenario_name,
):

    scenario = confirmed_scenarios[scenario_name]

    (
        group,
        signature,
        classification,
        public_key,
        issuer_signature,
        chain_profile,
    ) = EXPECTED_SCENARIOS[scenario_name]

    assert scenario["outcome"] == "CONFIRMED"

    assert scenario["protocol"] == "TLSv1.3"

    assert scenario["cipher"] in APPROVED_CIPHERS

    assert scenario["requested_group"] == group

    assert (
        scenario["negotiated_group"].lower()
        == group.lower()
    )

    assert (
        scenario["server_handshake_signature"]
        == signature
    )

    assert (
        scenario["authentication_classification"]
        == classification
    )

    assert scenario["server_public_key"] == public_key

    assert (
        scenario["server_issuer_signature"]
        == issuer_signature
    )

    expected_pqc = (
        "OBSERVED"
        if classification == "POST_QUANTUM"
        else "NOT_OBSERVED"
    )

    assert (
        scenario["pqc_server_authentication"]
        == expected_pqc
    )


# ==========================================
# 3. Certificate chain and trust
# 12 automated tests
# ==========================================

@pytest.mark.parametrize(
    "scenario_name",
    tuple(EXPECTED_SCENARIOS),
)
def test_real_certificate_chain_and_trust(
    confirmed_scenarios,
    scenario_name,
):

    scenario = confirmed_scenarios[scenario_name]

    expected_profile = (
        EXPECTED_SCENARIOS[scenario_name][5]
    )

    assert scenario["peer_chain_length"] == 2

    assert scenario["verified_chain_length"] == 3

    assert (
        scenario["verified_chain_algorithm_profile"]
        == expected_profile
    )

    assert (
        scenario["peer_chain_algorithm_profile"]
        == expected_profile
    )

    assert (
        scenario["certificate_verification"]
        == "VERIFIED"
    )

    assert (
        scenario["hostname_verification"]
        == "VERIFIED"
    )

    assert (
        scenario["fixture_identity_validation"]
        == "PASSED"
    )

    assert (
        scenario["certificate_extension_validation"]
        == "PASSED"
    )


# ==========================================
# 4. Evidence integrity and privacy
# 12 automated tests
# ==========================================

@pytest.mark.parametrize(
    "scenario_name",
    tuple(EXPECTED_SCENARIOS),
)
def test_real_authentication_evidence_integrity(
    confirmed_scenarios,
    scenario_name,
):

    scenario = confirmed_scenarios[scenario_name]

    assert set(scenario) == EXPECTED_SCENARIO_FIELDS

    assert scenario["evidence_validation"] == "PASSED"

    assert scenario["session_reused"] is False

    assert type(scenario["native_output_bytes"]) is int

    assert (
        0 < scenario["native_output_bytes"] <= 262144
    )

    duration = scenario["duration_seconds"]

    assert type(duration) in (int, float)

    assert math.isfinite(duration)

    assert 0 <= duration <= 15

    assert scenario["revocation_status"] == "NOT_ASSESSED"

    assert scenario["client_authentication"] == "NOT_ASSESSED"

    assert (
        scenario["overall_pqc_readiness"]
        == "NOT_ASSESSED"
    )


# ==========================================
# 5. Negative authentication scenarios
# 2 automated tests
# ==========================================

@pytest.mark.parametrize(
    "scenario_name",
    tuple(EXPECTED_REJECTIONS),
)
def test_real_authentication_rejection(
    rejected_scenarios,
    scenario_name,
):

    scenario = rejected_scenarios[scenario_name]

    assert set(scenario) == EXPECTED_REJECTION_FIELDS

    assert scenario["outcome"] == "REJECTED"

    assert (
        scenario["reason_code"]
        == EXPECTED_REJECTIONS[scenario_name]
    )

    assert scenario["authentication_confirmed"] is False

    assert (
        scenario["overall_pqc_readiness"]
        == "NOT_ASSESSED"
    )


# ==========================================
# 6. Runtime summary and cleanup
# 2 automated tests
# ==========================================

def test_real_authentication_runtime_summary(
    authentication_report,
    confirmed_scenarios,
    rejected_scenarios,
):

    report = authentication_report

    assert set(report) == EXPECTED_REPORT_FIELDS

    assert (
        report["source"]
        == "REAL_NATIVE_TLS_AUTHENTICATION"
    )

    assert report["network_scope"] == "LOOPBACK_ONLY"

    assert report["total_scenarios"] == 14

    assert report["confirmed_scenarios"] == 12

    assert report["rejected_scenarios"] == 2

    assert report["classical_authentication"] == 7

    assert report["pqc_authentication"] == 5

    assert report["overall_pqc_readiness"] == "NOT_ASSESSED"

    assert sum(
        item["authentication_classification"]
        == "CLASSICAL"
        for item in confirmed_scenarios.values()
    ) == 7

    assert sum(
        item["authentication_classification"]
        == "POST_QUANTUM"
        for item in confirmed_scenarios.values()
    ) == 5


def test_real_authentication_cleanup_and_scope(
    authentication_report,
):

    assert (
        authentication_report["temporary_directory_cleaned"]
        is True
    )

    assert (
        authentication_report["network_scope"]
        == "LOOPBACK_ONLY"
    )

    assert (
        authentication_report["overall_pqc_readiness"]
        == "NOT_ASSESSED"
    )
