import re

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from app.services.tls_certificate_executor import (
    CertificateExecutionError,
    MAX_CERTIFICATE_BYTES,
    MAX_NATIVE_OUTPUT_BYTES,
    extract_certificate_metadata,
    parse_native_certificate_output,
    validate_certificate_path,
    validate_native_binary,
)

from tests.local_native_certificate_runtime import (
    CERTIFICATE_SCENARIOS,
    run_all_certificate_scenarios,
)


# ==========================================
# 1. Shared Real Certificate Runtime
# ==========================================

@pytest.fixture(scope="module")
def certificate_report():

    validate_native_binary()

    report = run_all_certificate_scenarios()

    assert report["total_scenarios"] == 10

    assert report["confirmed_classifications"] == 10

    assert report["confirmed_classical"] == 6

    assert report["confirmed_post_quantum"] == 4

    assert report["temporary_directory_cleaned"] is True

    assert report["private_key_files_created"] == 0

    assert report["network_scope"] == "OFFLINE"

    return report


@pytest.fixture(scope="module")
def certificate_results(certificate_report):

    return {
        result["scenario"]: result
        for result in certificate_report["results"]
    }


SCENARIO_NAMES = tuple(
    scenario.name
    for scenario in CERTIFICATE_SCENARIOS
)


EXPECTED_PQC_CATEGORIES = {
    "ML_DSA_44": 2,
    "ML_DSA_65": 3,
    "ML_DSA_87": 5,
    "SLH_DSA_SHA2_128S": 1,
}


EXPECTED_CURVES = {
    "ECDSA_P256": "prime256v1",
    "ECDSA_P384": "secp384r1",
}


# ==========================================
# 2. Algorithm Classification
# 10 automated tests
# ==========================================

@pytest.mark.parametrize(
    "scenario",
    CERTIFICATE_SCENARIOS,
    ids=SCENARIO_NAMES,
)
def test_real_certificate_algorithm_classification(
    certificate_results,
    scenario,
):

    result = certificate_results[scenario.name]

    certificate = result["certificate"]

    public_key = certificate[
        "public_key_classification"
    ]

    signature = certificate[
        "signature_classification"
    ]

    assert result["classification_confirmed"] is True

    assert public_key["name"] == scenario.expected_key

    assert (
        signature["name"]
        == scenario.expected_signature
    )

    assert (
        public_key["classification"]
        == scenario.expected_classification
    )

    assert (
        signature["classification"]
        == scenario.expected_classification
    )

    assert public_key["role"] == "PUBLIC_KEY"

    assert (
        signature["role"]
        == "CERTIFICATE_SIGNATURE"
    )

    assert public_key["legacy"] is False

    assert signature["legacy"] is False

    expected_category = EXPECTED_PQC_CATEGORIES.get(
        scenario.name
    )

    assert (
        public_key["nist_security_category"]
        == expected_category
    )

    assert (
        signature["nist_security_category"]
        == expected_category
    )

    if scenario.expected_bits is not None:

        assert (
            certificate["public_key_bits"]
            == scenario.expected_bits
        )

    expected_curve = EXPECTED_CURVES.get(
        scenario.name
    )

    assert (
        certificate["public_key_curve"]
        == expected_curve
    )


# ==========================================
# 3. Certificate Identity and Validity
# 10 automated tests
# ==========================================

@pytest.mark.parametrize(
    "scenario_name",
    SCENARIO_NAMES,
)
def test_real_certificate_identity_and_validity(
    certificate_results,
    scenario_name,
):

    certificate = certificate_results[
        scenario_name
    ]["certificate"]

    assert certificate["version"] == 3

    assert (
        certificate["common_name"]
        == "tls-lab.test"
    )

    assert (
        certificate["subject"]
        == "CN=tls-lab.test"
    )

    assert (
        certificate["issuer"]
        == "CN=tls-lab.test"
    )

    assert certificate["dns_sans"] == [
        "tls-lab.test",
        "www.tls-lab.test",
    ]

    assert certificate["ip_sans"] == [
        "192.0.2.10",
        "2001:db8::10",
    ]

    assert re.fullmatch(
        r"[0-9A-F]{64}",
        certificate["sha256_fingerprint"],
    )

    assert re.fullmatch(
        r"[0-9A-F]{1,128}",
        certificate["serial_number"],
    )

    assert int(
        certificate["serial_number"],
        16,
    ) > 0

    not_before = datetime.fromisoformat(
        certificate["not_before"]
    )

    not_after = datetime.fromisoformat(
        certificate["not_after"]
    )

    assert not_before.utcoffset() == timedelta(0)

    assert not_after.utcoffset() == timedelta(0)

    assert not_after > not_before

    # OpenSSL may cross a clock-second boundary
    # while assigning certificate validity timestamps.
    expected_validity = timedelta(days=1)
    actual_validity = not_after - not_before

    assert abs(
        actual_validity - expected_validity
    ) <= timedelta(seconds=2)


# ==========================================
# 4. Evidence Provenance and Privacy
# 10 automated tests
# ==========================================

@pytest.mark.parametrize(
    "scenario_name",
    SCENARIO_NAMES,
)
def test_real_certificate_evidence_and_privacy(
    certificate_results,
    scenario_name,
):

    result = certificate_results[scenario_name]

    assert result["source"] == "REAL_NATIVE_X509_API"

    assert result["network_scope"] == "OFFLINE"

    assert result["metadata_validation"] == "PASSED"

    assert 0 <= result["duration_seconds"] <= 15

    assert (
        0 < result["native_output_bytes"]
        <= MAX_NATIVE_OUTPUT_BYTES
    )

    assert result["certificate_trust"] == "NOT_ASSESSED"

    assert result["tls_authentication"] == "NOT_ASSESSED"

    assert (
        result["certificate_chain_readiness"]
        == "NOT_ASSESSED"
    )

    assert (
        result["overall_pqc_readiness"]
        == "NOT_ASSESSED"
    )

    expected_result_fields = {
        "scenario",
        "classification_confirmed",
        "source",
        "network_scope",
        "certificate",
        "duration_seconds",
        "native_output_bytes",
        "metadata_validation",
        "certificate_trust",
        "tls_authentication",
        "certificate_chain_readiness",
        "overall_pqc_readiness",
    }

    assert set(result) == expected_result_fields

    expected_certificate_fields = {
        "version",
        "subject",
        "issuer",
        "common_name",
        "serial_number",
        "sha256_fingerprint",
        "not_before",
        "not_after",
        "public_key_algorithm",
        "public_key_bits",
        "public_key_security_bits",
        "public_key_curve",
        "signature_algorithm",
        "dns_sans",
        "ip_sans",
        "public_key_classification",
        "signature_classification",
    }

    assert (
        set(result["certificate"])
        == expected_certificate_fields
    )


# ==========================================
# 5. Malformed Input and Execution Security
# 10 automated tests
# ==========================================

def test_relative_certificate_path_rejected():

    with pytest.raises(
        CertificateExecutionError,
        match="INVALID_CERTIFICATE_PATH",
    ):

        validate_certificate_path(
            "certificate.pem"
        )


def test_missing_certificate_rejected(tmp_path):

    with pytest.raises(
        CertificateExecutionError,
        match="CERTIFICATE_FILE_UNAVAILABLE",
    ):

        validate_certificate_path(
            tmp_path / "missing.pem"
        )


def test_directory_input_rejected(tmp_path):

    with pytest.raises(
        CertificateExecutionError,
        match="INVALID_CERTIFICATE_FILE_TYPE",
    ):

        validate_certificate_path(tmp_path)


def test_symbolic_link_rejected(tmp_path):

    target = tmp_path / "target.pem"

    target.write_bytes(b"INVALID_CERTIFICATE")

    link = tmp_path / "link.pem"

    link.symlink_to(target)

    with pytest.raises(
        CertificateExecutionError,
        match="INVALID_CERTIFICATE_FILE_TYPE",
    ):

        validate_certificate_path(link)


def test_empty_certificate_rejected(tmp_path):

    certificate = tmp_path / "empty.pem"

    certificate.touch()

    with pytest.raises(
        CertificateExecutionError,
        match="INVALID_CERTIFICATE_FILE_SIZE",
    ):

        validate_certificate_path(certificate)


def test_oversized_certificate_rejected(tmp_path):

    certificate = tmp_path / "oversized.pem"

    certificate.write_bytes(
        b"A" * (MAX_CERTIFICATE_BYTES + 1)
    )

    with pytest.raises(
        CertificateExecutionError,
        match="INVALID_CERTIFICATE_FILE_SIZE",
    ):

        validate_certificate_path(certificate)


def test_native_malformed_certificate_rejected(
    tmp_path,
):

    certificate = tmp_path / "malformed.pem"

    certificate.write_bytes(
        b"-----BEGIN CERTIFICATE-----\n"
        b"INVALID_CERTIFICATE_DATA\n"
        b"-----END CERTIFICATE-----\n"
    )

    with pytest.raises(
        CertificateExecutionError,
        match="NATIVE_CERTIFICATE_EXTRACTION_FAILED",
    ):

        extract_certificate_metadata(certificate)


def test_duplicate_json_fields_rejected():

    with pytest.raises(
        CertificateExecutionError,
        match="DUPLICATE_JSON_FIELD",
    ):

        parse_native_certificate_output(
            b'{"version":3,"version":2}'
        )


def test_invalid_utf8_rejected():

    with pytest.raises(
        CertificateExecutionError,
        match="INVALID_NATIVE_JSON",
    ):

        parse_native_certificate_output(
            b"\xff\xfe\xff"
        )


def test_nonfinite_json_constant_rejected():

    with pytest.raises(
        CertificateExecutionError,
        match="INVALID_JSON_CONSTANT",
    ):

        parse_native_certificate_output(
            b'{"public_key_bits":NaN}'
        )
