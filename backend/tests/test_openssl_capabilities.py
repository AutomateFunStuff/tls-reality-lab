import json

from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from app.services.openssl_capabilities import (
    DiscoveryResult,
    discover_section,
    discover_openssl_capabilities,
)

from app.services.openssl_executor import (
    OpenSSLOperation,
    OpenSSLResult,
    OpenSSLExecutionError,
)

from app.services.openssl_version import (
    parse_openssl_version,
)


MODULE = "app.services.openssl_capabilities"


OUTPUTS = {
    OpenSSLOperation.VERSION: (
        "OpenSSL 3.6.2 7 Apr 2026 "
        "(Library: OpenSSL 3.6.2 7 Apr 2026)"
    ),

    OpenSSLOperation.TLS_CIPHERS: (
        "TLS_AES_256_GCM_SHA384 TLSv1.3 "
        "Kx=any Au=any Enc=AESGCM(256) Mac=AEAD\n"
        "ECDHE-RSA-AES256-GCM-SHA384 TLSv1.2 "
        "Kx=ECDH Au=RSA Enc=AESGCM(256) Mac=AEAD"
    ),

    OpenSSLOperation.TLS_GROUPS: (
        "x25519:secp256r1:"
        "X25519MLKEM768:MLKEM768"
    ),

    OpenSSLOperation.KEM_ALGORITHMS: (
        "X25519MLKEM768 @ default\n"
        "{ ML-KEM-768, MLKEM768 } @ default"
    ),

    OpenSSLOperation.TLS_SIGNATURE_ALGORITHMS: (
        "rsa_pss_rsae_sha256:"
        "ecdsa_secp256r1_sha256:"
        "mldsa65"
    ),

    OpenSSLOperation.SIGNATURE_ALGORITHMS: (
        "RSA @ default\n"
        "{ ML-DSA-65, MLDSA65 } @ default\n"
        "SLH-DSA-SHA2-128s @ default"
    ),
}


def run_discovery(
    *,
    failures=(),
    overrides=None,
):

    outputs = dict(OUTPUTS)

    if overrides:
        outputs.update(overrides)

    def fake_executor(operation, *, binary=None):

        if operation in failures:

            raise OpenSSLExecutionError(
                "Internal diagnostic information."
            )

        return OpenSSLResult(
            operation=operation,
            output=outputs[operation],
        )

    with patch(
        f"{MODULE}.execute_openssl",
        side_effect=fake_executor,
    ):

        return discover_openssl_capabilities()


@pytest.fixture
def complete_report():

    return run_discovery()


# ==========================================
# 1. Complete discovery - 8 tests
# ==========================================

def test_complete_status(complete_report):

    assert complete_report.status == "COMPLETE"


def test_successful_sections(complete_report):

    assert complete_report.successful_sections == 6


def test_failed_sections(complete_report):

    assert complete_report.failed_sections == 0


def test_version(complete_report):

    assert complete_report.version.data.version == "3.6.2"


def test_cipher_count(complete_report):

    assert complete_report.cipher_count == 2


def test_tls13_cipher_count(complete_report):

    assert complete_report.tls13_cipher_count == 1


def test_group_count(complete_report):

    assert complete_report.tls_group_count == 4


def test_signature_count(complete_report):

    assert complete_report.tls_signature_count == 3


# ==========================================
# 2. PQC indicators - 6 tests
# ==========================================

@pytest.mark.parametrize(
    "field",
    [
        "hybrid_tls_groups",
        "standalone_pqc_tls_groups",
        "ml_kem_provider",
        "pqc_tls_signatures",
        "ml_dsa_provider",
        "slh_dsa_provider",
    ],
)
def test_pqc_indicators(complete_report, field):

    assert getattr(
        complete_report.pqc,
        field,
    ) is True


# ==========================================
# 3. Partial discovery - 6 tests
# ==========================================

@pytest.mark.parametrize(
    "operation",
    list(OpenSSLOperation),
)
def test_partial_discovery(operation):

    report = run_discovery(
        failures=(operation,),
    )

    assert report.status == "PARTIAL"

    assert report.successful_sections == 5

    assert report.failed_sections == 1


# ==========================================
# 4. Parsing failures - 6 tests
# ==========================================

@pytest.mark.parametrize(
    "operation",
    list(OpenSSLOperation),
)
def test_parsing_failure(operation):

    report = run_discovery(
        overrides={
            operation: "Invalid metadata !!!"
        },
    )

    assert report.status == "PARTIAL"

    failures = [
        section
        for section in report.sections
        if not section.available
    ]

    assert len(failures) == 1

    assert failures[0].error_code == (
        "PARSING_FAILED"
    )


# ==========================================
# 5. Unknown capability handling - 5 tests
# ==========================================

def test_unknown_tls_groups():

    report = run_discovery(
        failures=(
            OpenSSLOperation.TLS_GROUPS,
        ),
    )

    assert report.tls_group_count is None

    assert report.pqc.hybrid_tls_groups is None

    assert (
        report.pqc.standalone_pqc_tls_groups
        is None
    )

    assert report.pqc.ml_kem_provider is True


def test_unknown_provider_kems():

    report = run_discovery(
        failures=(
            OpenSSLOperation.KEM_ALGORITHMS,
        ),
    )

    assert report.pqc.ml_kem_provider is None

    assert report.pqc.hybrid_tls_groups is True


def test_unknown_tls_signatures():

    report = run_discovery(
        failures=(
            OpenSSLOperation.TLS_SIGNATURE_ALGORITHMS,
        ),
    )

    assert report.tls_signature_count is None

    assert report.pqc.pqc_tls_signatures is None

    assert report.pqc.ml_dsa_provider is True


def test_unknown_provider_signatures():

    report = run_discovery(
        failures=(
            OpenSSLOperation.SIGNATURE_ALGORITHMS,
        ),
    )

    assert report.pqc.ml_dsa_provider is None

    assert report.pqc.slh_dsa_provider is None


def test_all_discovery_unavailable():

    report = run_discovery(
        failures=tuple(OpenSSLOperation),
    )

    assert report.status == "UNAVAILABLE"

    assert report.successful_sections == 0

    assert report.failed_sections == 6

    assert report.cipher_count is None


# ==========================================
# 6. Negative capability evidence - 3 tests
# ==========================================

def test_classical_only_groups():

    report = run_discovery(
        overrides={
            OpenSSLOperation.TLS_GROUPS:
                "x25519:secp256r1"
        },
    )

    assert report.pqc.hybrid_tls_groups is False

    assert (
        report.pqc.standalone_pqc_tls_groups
        is False
    )


def test_classical_only_signatures():

    report = run_discovery(
        overrides={
            OpenSSLOperation.TLS_SIGNATURE_ALGORITHMS:
                "rsa_pss_rsae_sha256:ed25519"
        },
    )

    assert report.pqc.pqc_tls_signatures is False


def test_no_pqc_provider_algorithms():

    report = run_discovery(
        overrides={
            OpenSSLOperation.KEM_ALGORITHMS:
                "X25519 @ default",

            OpenSSLOperation.SIGNATURE_ALGORITHMS:
                "RSA @ default",
        },
    )

    assert report.pqc.ml_kem_provider is False

    assert report.pqc.ml_dsa_provider is False

    assert report.pqc.slh_dsa_provider is False


# ==========================================
# 7. Report security and serialization - 4 tests
# ==========================================

def test_report_serializable(complete_report):

    encoded = json.dumps(
        complete_report.to_dict()
    )

    decoded = json.loads(encoded)

    assert decoded["status"] == "COMPLETE"

    assert decoded["source"] == "LOCAL_OPENSSL"

    assert decoded["summary"]["cipher_count"] == 2


def test_internal_error_not_exposed():

    report = run_discovery(
        failures=(
            OpenSSLOperation.VERSION,
        ),
    )

    encoded = json.dumps(
        report.to_dict()
    )

    assert "Internal diagnostic information" not in encoded

    assert "EXECUTION_FAILED" in encoded


def test_report_immutable(complete_report):

    with pytest.raises(FrozenInstanceError):

        complete_report.source = "MODIFIED"


def test_discovery_result_available():

    result = DiscoveryResult(
        status="AVAILABLE",
        data=None,
    )

    assert result.available is False


# ==========================================
# 8. Executor integration - 2 tests
# ==========================================

def test_all_operations_executed_once():

    def fake_executor(operation, *, binary=None):

        return OpenSSLResult(
            operation=operation,
            output=OUTPUTS[operation],
        )

    with patch(
        f"{MODULE}.execute_openssl",
        side_effect=fake_executor,
    ) as mocked:

        discover_openssl_capabilities(
            binary="/trusted/bin/openssl"
        )

        assert mocked.call_count == 6

        operations = [
            call.args[0]
            for call in mocked.call_args_list
        ]

        assert set(operations) == set(
            OpenSSLOperation
        )

        for call in mocked.call_args_list:

            assert call.kwargs["binary"] == (
                "/trusted/bin/openssl"
            )


def test_unexpected_programming_error_propagates():

    with patch(
        f"{MODULE}.execute_openssl",
        side_effect=RuntimeError(
            "Unexpected programming error"
        ),
    ):

        with pytest.raises(RuntimeError):

            discover_section(
                OpenSSLOperation.VERSION,
                parse_openssl_version,
            )
