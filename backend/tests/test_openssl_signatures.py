from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from app.services.openssl_signatures import (
    OpenSSLSignatureError,
    OpenSSLSignatureInventory,
    classify_tls_signature,
    parse_tls_signatures,
    parse_provider_signatures,
    detect_openssl_signatures,
)

from app.services.openssl_executor import (
    OpenSSLOperation,
    OpenSSLResult,
    OpenSSLExecutionError,
)


TLS_OUTPUT = ":".join([
    "ecdsa_secp256r1_sha256",
    "ecdsa_secp384r1_sha384",
    "ecdsa_secp521r1_sha512",
    "ed25519",
    "ed448",
    "ecdsa_sha224",
    "ecdsa_sha1",
    "ecdsa_brainpoolP256r1tls13_sha256",
    "ecdsa_brainpoolP384r1tls13_sha384",
    "ecdsa_brainpoolP512r1tls13_sha512",
    "rsa_pss_rsae_sha256",
    "rsa_pss_rsae_sha384",
    "rsa_pss_rsae_sha512",
    "rsa_pss_pss_sha256",
    "rsa_pss_pss_sha384",
    "rsa_pss_pss_sha512",
    "rsa_pkcs1_sha256",
    "rsa_pkcs1_sha384",
    "rsa_pkcs1_sha512",
    "rsa_pkcs1_sha224",
    "rsa_pkcs1_sha1",
    "dsa_sha256",
    "dsa_sha384",
    "dsa_sha512",
    "dsa_sha224",
    "dsa_sha1",
    "mldsa44",
    "mldsa65",
    "mldsa87",
])


PROVIDER_OUTPUT = """
{ 1.2.840.113549.1.1.1, RSA, rsaEncryption } @ default
ECDSA @ default
{ 1.3.101.112, ED25519 } @ default
{ 2.16.840.1.101.3.4.3.17, ML-DSA-44, MLDSA44 } @ default
{ 2.16.840.1.101.3.4.3.18, ML-DSA-65, MLDSA65 } @ default
{ 2.16.840.1.101.3.4.3.19, ML-DSA-87, MLDSA87 } @ default
SLH-DSA-SHA2-128s @ default
{ RSA-SHA2-512/224, RSA-SHA512-224 } @ default
HMAC @ default
"""


def make_inventory():

    return OpenSSLSignatureInventory(
        tls_signatures=parse_tls_signatures(
            TLS_OUTPUT
        ),
        provider_signatures=parse_provider_signatures(
            PROVIDER_OUTPUT
        ),
    )


# ==========================================
# 1. Classical signatures - 10 tests
# ==========================================

@pytest.mark.parametrize(
    "name,family,parameter,hash_name",
    [
        (
            "rsa_pss_rsae_sha256",
            "RSA", "RSA_PSS_RSAE", "SHA256",
        ),
        (
            "rsa_pss_pss_sha384",
            "RSA", "RSA_PSS_PSS", "SHA384",
        ),
        (
            "rsa_pkcs1_sha512",
            "RSA", "RSA_PKCS1_V1_5", "SHA512",
        ),
        (
            "ecdsa_secp256r1_sha256",
            "ECDSA", "secp256r1", "SHA256",
        ),
        (
            "ecdsa_secp384r1_sha384",
            "ECDSA", "secp384r1", "SHA384",
        ),
        (
            "ecdsa_secp521r1_sha512",
            "ECDSA", "secp521r1", "SHA512",
        ),
        (
            "ed25519",
            "EDDSA", "ed25519", None,
        ),
        (
            "ed448",
            "EDDSA", "ed448", None,
        ),
        (
            "dsa_sha256",
            "DSA", None, "SHA256",
        ),
        (
            "ecdsa_brainpoolP256r1tls13_sha256",
            "ECDSA", "brainpoolp256r1tls13",
            "SHA256",
        ),
    ],
)
def test_classical_signatures(
    name, family, parameter, hash_name
):

    result = classify_tls_signature(name)

    assert result.classification == "CLASSICAL"
    assert result.family == family
    assert result.parameter_set == parameter
    assert result.hash_algorithm == hash_name
    assert result.security_category is None


# ==========================================
# 2. PQC signatures - 3 tests
# ==========================================

@pytest.mark.parametrize(
    "name,parameter,category",
    [
        ("mldsa44", "ML-DSA-44", 2),
        ("mldsa65", "ML-DSA-65", 3),
        ("mldsa87", "ML-DSA-87", 5),
    ],
)
def test_pqc_signatures(name, parameter, category):

    result = classify_tls_signature(name)

    assert result.family == "ML_DSA"
    assert result.classification == "POST_QUANTUM"
    assert result.parameter_set == parameter
    assert result.security_category == category
    assert result.hash_algorithm is None


# ==========================================
# 3. Unknown signatures - 3 tests
# ==========================================

@pytest.mark.parametrize(
    "name",
    [
        "FutureSignature",
        "mldsa999",
        "slh_dsa_sha2_128s",
    ],
)
def test_unknown_signature(name):

    result = classify_tls_signature(name)

    assert result.classification == "UNKNOWN"
    assert result.family == "UNKNOWN"
    assert result.security_category is None


# ==========================================
# 4. Legacy hash detection - 4 tests
# ==========================================

@pytest.mark.parametrize(
    "name,expected",
    [
        ("rsa_pkcs1_sha1", True),
        ("ecdsa_sha1", True),
        ("dsa_sha1", True),
        ("rsa_pss_rsae_sha256", False),
    ],
)
def test_legacy_hash(name, expected):

    assert (
        classify_tls_signature(name).legacy_hash
        is expected
    )


# ==========================================
# 5. Invalid metadata - 6 tests
# ==========================================

@pytest.mark.parametrize(
    "output",
    [
        "",
        None,
        "ed25519::mldsa65",
        "ed25519;invalid",
        "A" * 129,
        ":".join(["ed25519"] * 513),
    ],
)
def test_invalid_tls_output(output):

    with pytest.raises(OpenSSLSignatureError):
        parse_tls_signatures(output)


# ==========================================
# 6. Inventory processing - 8 tests
# ==========================================

def test_total_schemes():
    assert make_inventory().total_schemes == 29


def test_classical_count():
    assert len(
        make_inventory().classical_schemes
    ) == 26


def test_pqc_count():
    assert len(
        make_inventory().pqc_schemes
    ) == 3


def test_unknown_count():
    assert len(
        make_inventory().unknown_schemes
    ) == 0


def test_family_counts():

    assert make_inventory().family_counts == {
        "RSA": 11,
        "ECDSA": 8,
        "EDDSA": 2,
        "DSA": 5,
        "ML_DSA": 3,
    }


def test_duplicate_removed():

    result = parse_tls_signatures(
        "mldsa65:MLDSA65:mldsa65"
    )

    assert len(result) == 1


def test_signature_immutable():

    result = classify_tls_signature("mldsa65")

    with pytest.raises(FrozenInstanceError):
        result.name = "modified"


def test_tls_lookup():

    inventory = make_inventory()

    assert inventory.has_tls_signature("MLDSA65")
    assert not inventory.has_tls_signature(
        "SLH-DSA-SHA2-128s"
    )


# ==========================================
# 7. Provider inventory - 3 tests
# ==========================================

def test_provider_alias_lookup():

    inventory = make_inventory()

    assert inventory.has_provider_signature(
        "ML-DSA-65"
    )

    assert inventory.has_provider_signature(
        "MLDSA65"
    )

    assert inventory.has_provider_signature(
        "RSA-SHA2-512/224"
    )


def test_provider_only_signature():

    inventory = make_inventory()

    assert inventory.has_provider_signature(
        "SLH-DSA-SHA2-128s"
    )

    assert not inventory.has_tls_signature(
        "SLH-DSA-SHA2-128s"
    )


def test_invalid_provider_output():

    with pytest.raises(OpenSSLSignatureError):
        parse_provider_signatures(
            "Invalid provider output"
        )


# ==========================================
# 8. Executor integration - 3 tests
# ==========================================

def test_detect_signatures():

    with patch(
        "app.services.openssl_signatures.execute_openssl",
        side_effect=[
            OpenSSLResult(
                operation=(
                    OpenSSLOperation.TLS_SIGNATURE_ALGORITHMS
                ),
                output=TLS_OUTPUT,
            ),
            OpenSSLResult(
                operation=(
                    OpenSSLOperation.SIGNATURE_ALGORITHMS
                ),
                output=PROVIDER_OUTPUT,
            ),
        ],
    ) as mocked:

        result = detect_openssl_signatures()

        assert result.total_schemes == 29
        assert mocked.call_count == 2


def test_custom_binary_forwarded():

    binary = "/trusted/bin/openssl"

    with patch(
        "app.services.openssl_signatures.execute_openssl",
        side_effect=[
            OpenSSLResult(
                operation=(
                    OpenSSLOperation.TLS_SIGNATURE_ALGORITHMS
                ),
                output=TLS_OUTPUT,
            ),
            OpenSSLResult(
                operation=(
                    OpenSSLOperation.SIGNATURE_ALGORITHMS
                ),
                output=PROVIDER_OUTPUT,
            ),
        ],
    ) as mocked:

        detect_openssl_signatures(binary=binary)

        for call in mocked.call_args_list:
            assert call.kwargs["binary"] == binary


def test_executor_failure():

    with patch(
        "app.services.openssl_signatures.execute_openssl",
        side_effect=OpenSSLExecutionError(
            "Discovery failed."
        ),
    ):

        with pytest.raises(OpenSSLExecutionError):
            detect_openssl_signatures()
