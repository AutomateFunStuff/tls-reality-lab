import copy
import os
import tempfile

from pathlib import Path

import pytest

from app.core.config import settings

from app.services.openssl_executor import (
    validate_openssl_binary,
)

from app.services.tls_pqc_policy import (
    APPROVED_PQC_GROUPS,
)

from app.services.tls_pqc_intelligence import (
    normalize_pqc_group,
)

from tests.local_tls_runtime import (
    create_test_certificate,
)

from tests.local_native_pqc_runtime import (
    NATIVE_BINARY,
    APPROVED_TLS13_CIPHERS,
    EXPECTED_METADATA_FIELDS,
    create_wrong_hostname_certificate,
    run_all_native_pqc_scenarios,
    validate_native_metadata,
)


# ==========================================
# 1. Test Configuration
# ==========================================

PQC_NAMES = tuple(
    group.name
    for group in APPROVED_PQC_GROUPS
)

PQC_POLICY = {
    group.name: group
    for group in APPROVED_PQC_GROUPS
}

NEGATIVE_SCENARIOS = (
    "CLASSICAL_HYBRID_MISMATCH",
    "HYBRID_STANDALONE_MISMATCH",
    "STANDALONE_GROUP_MISMATCH",
)


# ==========================================
# 2. Real Native Runtime Fixture
# ==========================================

@pytest.fixture(scope="module")
def native_pqc_runtime():

    openssl_binary = validate_openssl_binary(
        settings.openssl_binary
    )

    assert NATIVE_BINARY.is_file(), (
        "PQC native executable is missing"
    )

    assert os.access(
        NATIVE_BINARY,
        os.X_OK,
    ), (
        "PQC native executable is not executable"
    )

    native_binary = NATIVE_BINARY.resolve(
        strict=True
    )

    with tempfile.TemporaryDirectory(
        prefix="tls-pqc-integration-"
    ) as directory:

        temporary_path = Path(directory)

        certificate, private_key = (
            create_test_certificate(
                openssl_binary,
                temporary_path,
            )
        )

        wrong_certificate, wrong_private_key = (
            create_wrong_hostname_certificate(
                openssl_binary,
                temporary_path,
            )
        )

        results = run_all_native_pqc_scenarios(
            openssl_binary,
            native_binary,
            certificate,
            private_key,
            wrong_certificate,
            wrong_private_key,
        )

    indexed_results = {
        result["scenario"]: result
        for result in results
    }

    assert len(results) == 10

    assert len(indexed_results) == 10

    return {
        "results": indexed_results,
        "temporary_directory_cleaned": (
            not temporary_path.exists()
        ),
    }


def matching_result(runtime, group_name):

    return runtime["results"][
        f"MATCHING_{group_name}"
    ]


# ==========================================
# 3. Exact Negotiation Tests
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "group_name",
    PQC_NAMES,
)
def test_exact_pqc_negotiation(
    native_pqc_runtime,
    group_name,
):

    result = matching_result(
        native_pqc_runtime,
        group_name,
    )

    assert result["returncode"] == 0

    assert result["outcome"] == "NEGOTIATED"

    assert result["negotiation_confirmed"] is True

    assert result["normalized_group"] == group_name

    assert result["server_group"] == group_name

    assert result["client_group"] == group_name

    assert result["reason_code"] is None


# ==========================================
# 4. Protocol and Cipher Tests
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "group_name",
    PQC_NAMES,
)
def test_pqc_protocol_and_cipher(
    native_pqc_runtime,
    group_name,
):

    result = matching_result(
        native_pqc_runtime,
        group_name,
    )

    metadata = result["native_metadata"]

    assert (
        metadata["negotiated_protocol"]
        == "TLSv1.3"
    )

    assert (
        metadata["negotiated_cipher"]
        in APPROVED_TLS13_CIPHERS
    )

    assert (
        metadata["requested_group"]
        == group_name
    )


# ==========================================
# 5. Native Group API Agreement
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "group_name",
    PQC_NAMES,
)
def test_native_pqc_group_api_agreement(
    native_pqc_runtime,
    group_name,
):

    result = matching_result(
        native_pqc_runtime,
        group_name,
    )

    metadata = result["native_metadata"]

    direct_group = normalize_pqc_group(
        metadata["negotiated_group"]
    )

    alternative_group = normalize_pqc_group(
        metadata["alternative_group_name"]
    )

    assert direct_group == group_name

    assert alternative_group == group_name

    assert direct_group == alternative_group

    group_id = metadata["negotiated_group_id"]

    assert type(group_id) is int

    assert 0 < group_id <= 2147483647


# ==========================================
# 6. Certificate Verification
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "group_name",
    PQC_NAMES,
)
def test_pqc_certificate_verification(
    native_pqc_runtime,
    group_name,
):

    result = matching_result(
        native_pqc_runtime,
        group_name,
    )

    metadata = result["native_metadata"]

    assert (
        metadata["certificate_verification"]
        == "VERIFIED"
    )

    assert (
        result["authentication_readiness"]
        == "NOT_ASSESSED"
    )

    assert (
        result["certificate_chain_readiness"]
        == "NOT_ASSESSED"
    )

    assert (
        result["overall_pqc_readiness"]
        == "NOT_ASSESSED"
    )


# ==========================================
# 7. PQC Classification and Assessment
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "group_name",
    PQC_NAMES,
)
def test_pqc_security_classification(
    native_pqc_runtime,
    group_name,
):

    result = matching_result(
        native_pqc_runtime,
        group_name,
    )

    policy = PQC_POLICY[group_name]

    assert (
        result["key_exchange_classification"]
        == policy.classification
    )

    assert (
        result["classical_component"]
        == policy.classical_component
    )

    assert (
        result["pqc_component"]
        == policy.pqc_component
    )

    assert (
        result["kem_security_category"]
        == policy.kem_security_category
    )

    expected_establishment = (
        "HYBRID"
        if policy.classification == "HYBRID"
        else "STANDALONE_PQC"
    )

    assert (
        result["pqc_key_establishment"]
        == expected_establishment
    )

    assert (
        result["hndl_assessment"]
        == "CONDITIONALLY_MITIGATED"
    )


# ==========================================
# 8. Incompatible Group Rejection
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "scenario",
    NEGATIVE_SCENARIOS,
)
def test_incompatible_pqc_groups(
    native_pqc_runtime,
    scenario,
):

    result = native_pqc_runtime[
        "results"
    ][scenario]

    assert result["returncode"] == 1

    assert (
        result["negotiation_confirmed"]
        is False
    )

    assert (
        result["outcome"]
        == "HANDSHAKE_NOT_CONFIRMED"
    )

    assert (
        result["reason_code"]
        == "HANDSHAKE_NOT_CONFIRMED"
    )

    assert "native_metadata" not in result

    assert "hndl_assessment" not in result


# ==========================================
# 9. Certificate Hostname Rejection
# 1 test
# ==========================================

def test_pqc_certificate_hostname_rejection(
    native_pqc_runtime,
):

    result = native_pqc_runtime[
        "results"
    ]["CERTIFICATE_HOSTNAME_MISMATCH"]

    assert result["returncode"] == 1

    assert (
        result["negotiation_confirmed"]
        is False
    )

    assert (
        result["outcome"]
        == "CERTIFICATE_ERROR"
    )

    assert (
        result["reason_code"]
        == "CERTIFICATE_VERIFICATION_FAILED"
    )

    assert "native_metadata" not in result

    assert (
        result["overall_pqc_readiness"]
        == "NOT_ASSESSED"
    )


# ==========================================
# 10. Native Integrity and Privacy
# 6 tests
# ==========================================

def test_native_pqc_metadata_schema(
    native_pqc_runtime,
):

    for group_name in PQC_NAMES:

        result = matching_result(
            native_pqc_runtime,
            group_name,
        )

        metadata = result["native_metadata"]

        assert (
            set(metadata)
            == EXPECTED_METADATA_FIELDS
        )

        assert validate_native_metadata(
            metadata,
            group_name,
        )

        assert (
            metadata["source"]
            == "NATIVE_OPENSSL_API"
        )

        assert (
            metadata["network_scope"]
            == "LOOPBACK_ONLY"
        )

        assert (
            metadata["build_policy"]
            == "PQC_ENABLED"
        )


def test_native_pqc_runtime_version_and_ids(
    native_pqc_runtime,
):

    versions = set()

    identifiers = set()

    for group_name in PQC_NAMES:

        result = matching_result(
            native_pqc_runtime,
            group_name,
        )

        metadata = result["native_metadata"]

        version = metadata[
            "openssl_runtime_version"
        ]

        assert isinstance(version, str)

        assert version

        assert len(version) <= 128

        versions.add(version)

        identifiers.add(
            metadata["negotiated_group_id"]
        )

    assert len(versions) == 1

    assert len(identifiers) == len(PQC_NAMES)


def test_native_pqc_conflicting_evidence(
    native_pqc_runtime,
):

    result = matching_result(
        native_pqc_runtime,
        "X25519MLKEM768",
    )

    metadata = copy.deepcopy(
        result["native_metadata"]
    )

    metadata["alternative_group_name"] = (
        "MLKEM768"
    )

    assert not validate_native_metadata(
        metadata,
        "X25519MLKEM768",
    )


def test_native_pqc_missing_group_evidence(
    native_pqc_runtime,
):

    result = matching_result(
        native_pqc_runtime,
        "MLKEM768",
    )

    metadata = copy.deepcopy(
        result["native_metadata"]
    )

    metadata["negotiated_group"] = None

    assert not validate_native_metadata(
        metadata,
        "MLKEM768",
    )


def test_native_pqc_unexpected_metadata_rejected(
    native_pqc_runtime,
):

    result = matching_result(
        native_pqc_runtime,
        "MLKEM1024",
    )

    metadata = copy.deepcopy(
        result["native_metadata"]
    )

    metadata["unexpected_field"] = (
        "SYNTHETIC_TEST_MARKER"
    )

    assert not validate_native_metadata(
        metadata,
        "MLKEM1024",
    )


def test_native_pqc_cleanup_and_report_privacy(
    native_pqc_runtime,
):

    assert (
        native_pqc_runtime[
            "temporary_directory_cleaned"
        ]
        is True
    )

    base_fields = {
        "scenario",
        "server_group",
        "client_group",
        "returncode",
        "negotiation_confirmed",
        "duration_seconds",
        "authentication_readiness",
        "certificate_chain_readiness",
        "overall_pqc_readiness",
        "outcome",
        "reason_code",
    }

    success_fields = {
        "native_metadata",
        "normalized_group",
        "key_exchange_classification",
        "classical_component",
        "pqc_component",
        "kem_security_category",
        "pqc_key_establishment",
        "hndl_assessment",
    }

    results = native_pqc_runtime["results"]

    confirmed = 0

    for result in results.values():

        if result["negotiation_confirmed"]:

            confirmed += 1

            assert set(result) == (
                base_fields | success_fields
            )

            assert set(
                result["native_metadata"]
            ) == EXPECTED_METADATA_FIELDS

        else:

            assert set(result) == base_fields

        assert (
            result["overall_pqc_readiness"]
            == "NOT_ASSESSED"
        )

        assert (
            0 <= result["duration_seconds"] <= 15
        )

    assert confirmed == 6

    assert len(results) == 10
