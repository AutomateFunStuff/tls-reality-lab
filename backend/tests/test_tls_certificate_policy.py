from dataclasses import FrozenInstanceError

import pytest

from app.services.tls_certificate_policy import (
    CertificateAlgorithmClass,
    CertificateAlgorithmRole,
    PUBLIC_KEY_ALGORITHMS,
    CERTIFICATE_SIGNATURE_ALGORITHMS,
    classify_public_key,
    classify_certificate_signature,
)


CLASSICAL = CertificateAlgorithmClass.CLASSICAL

POST_QUANTUM = (
    CertificateAlgorithmClass.POST_QUANTUM
)

UNKNOWN = CertificateAlgorithmClass.UNKNOWN


# ==========================================
# 1. Classical Public Keys
# 8 tests
# ==========================================

@pytest.mark.parametrize(
    "value, expected, family",
    (
        ("RSA", "RSA", "RSA"),
        ("rsaEncryption", "RSA", "RSA"),
        ("1.2.840.113549.1.1.1", "RSA", "RSA"),
        ("RSA-PSS", "RSA-PSS", "RSA"),
        ("id-ecPublicKey", "EC", "EC"),
        ("ED25519", "ED25519", "EDDSA"),
        ("ED448", "ED448", "EDDSA"),
        ("DSA", "DSA", "DSA"),
    ),
)
def test_classical_public_keys(
    value,
    expected,
    family,
):

    result = classify_public_key(value)

    assert result.name == expected

    assert result.family == family

    assert result.classification == CLASSICAL

    assert (
        result.role
        == CertificateAlgorithmRole.PUBLIC_KEY
    )

    assert result.nist_security_category is None

    assert result.digest is None

    assert result.legacy is (family == "DSA")


# ==========================================
# 2. ML-DSA Classification
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "value, expected, category",
    (
        ("ML-DSA-44", "ML-DSA-44", 2),
        ("MLDSA65", "ML-DSA-65", 3),
        ("id-ml-dsa-87", "ML-DSA-87", 5),
        (
            "2.16.840.1.101.3.4.3.17",
            "ML-DSA-44",
            2,
        ),
        (
            "2.16.840.1.101.3.4.3.18",
            "ML-DSA-65",
            3,
        ),
        (
            "2.16.840.1.101.3.4.3.19",
            "ML-DSA-87",
            5,
        ),
    ),
)
def test_ml_dsa_algorithms(
    value,
    expected,
    category,
):

    key = classify_public_key(value)

    signature = (
        classify_certificate_signature(value)
    )

    for result in (key, signature):

        assert result.name == expected

        assert result.family == "ML_DSA"

        assert result.classification == POST_QUANTUM

        assert (
            result.nist_security_category
            == category
        )

        assert result.digest is None

        assert result.legacy is False

    assert key.role != signature.role


# ==========================================
# 3. SLH-DSA Classification
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "value, expected, category",
    (
        (
            "SLH-DSA-SHA2-128s",
            "SLH-DSA-SHA2-128s",
            1,
        ),
        (
            "SLH-DSA-SHA2-192f",
            "SLH-DSA-SHA2-192f",
            3,
        ),
        (
            "SLH-DSA-SHA2-256s",
            "SLH-DSA-SHA2-256s",
            5,
        ),
        (
            "id-slh-dsa-shake-128f",
            "SLH-DSA-SHAKE-128f",
            1,
        ),
        (
            "2.16.840.1.101.3.4.3.28",
            "SLH-DSA-SHAKE-192s",
            3,
        ),
        (
            "2.16.840.1.101.3.4.3.31",
            "SLH-DSA-SHAKE-256f",
            5,
        ),
    ),
)
def test_slh_dsa_algorithms(
    value,
    expected,
    category,
):

    key = classify_public_key(value)

    signature = (
        classify_certificate_signature(value)
    )

    for result in (key, signature):

        assert result.name == expected

        assert result.family == "SLH_DSA"

        assert result.classification == POST_QUANTUM

        assert (
            result.nist_security_category
            == category
        )

        assert result.digest is None


# ==========================================
# 4. Classical Certificate Signatures
# 8 tests
# ==========================================

@pytest.mark.parametrize(
    "value, expected, digest, legacy",
    (
        (
            "sha256WithRSAEncryption",
            "RSA-SHA256",
            "SHA256",
            False,
        ),
        (
            "RSA-SHA2-384",
            "RSA-SHA384",
            "SHA384",
            False,
        ),
        (
            "1.2.840.113549.1.1.5",
            "RSA-SHA1",
            "SHA1",
            True,
        ),
        (
            "md5WithRSAEncryption",
            "RSA-MD5",
            "MD5",
            True,
        ),
        (
            "rsassaPss",
            "RSA-PSS",
            None,
            False,
        ),
        (
            "ecdsa-with-SHA256",
            "ECDSA-SHA256",
            "SHA256",
            False,
        ),
        (
            "ED25519",
            "ED25519",
            None,
            False,
        ),
        (
            "ED448",
            "ED448",
            None,
            False,
        ),
    ),
)
def test_classical_certificate_signatures(
    value,
    expected,
    digest,
    legacy,
):

    result = classify_certificate_signature(
        value
    )

    assert result.name == expected

    assert result.classification == CLASSICAL

    assert result.digest == digest

    assert result.legacy is legacy

    assert (
        result.role
        == CertificateAlgorithmRole.CERTIFICATE_SIGNATURE
    )

    assert result.nist_security_category is None


# ==========================================
# 5. Unknown and Invalid Inputs
# 8 tests
# ==========================================

@pytest.mark.parametrize(
    "value",
    (
        None,
        "",
        123,
        "A" * 129,
        "RSA\n",
        "ML-DSA-999",
        "MLKEM768",
        "ML-DSA-65:RSA",
    ),
)
def test_unknown_algorithm_inputs(value):

    key = classify_public_key(value)

    signature = (
        classify_certificate_signature(value)
    )

    for result in (key, signature):

        assert result.name == "UNKNOWN"

        assert result.family == "UNKNOWN"

        assert result.classification == UNKNOWN

        assert result.digest is None

        assert result.nist_security_category is None


# ==========================================
# 6. Registry Integrity
# 4 tests
# ==========================================

def test_certificate_algorithm_role_separation():

    assert (
        classify_public_key(
            "sha256WithRSAEncryption"
        ).classification
        == UNKNOWN
    )

    assert (
        classify_certificate_signature(
            "rsaEncryption"
        ).classification
        == UNKNOWN
    )

    assert (
        classify_certificate_signature(
            "EC"
        ).classification
        == UNKNOWN
    )

    key = classify_public_key("ML-DSA-65")

    signature = (
        classify_certificate_signature(
            "RSA-SHA256"
        )
    )

    assert key.classification == POST_QUANTUM

    assert signature.classification == CLASSICAL


def test_algorithm_registries_are_immutable():

    with pytest.raises(TypeError):

        PUBLIC_KEY_ALGORITHMS["new"] = None

    with pytest.raises(TypeError):

        CERTIFICATE_SIGNATURE_ALGORITHMS[
            "new"
        ] = None


def test_algorithm_metadata_is_immutable():

    result = classify_public_key("RSA")

    with pytest.raises(FrozenInstanceError):

        result.name = "ML-DSA-65"


def test_complete_pqc_registry():

    keys = {
        algorithm.name
        for algorithm in PUBLIC_KEY_ALGORITHMS.values()
        if algorithm.classification == POST_QUANTUM
    }

    signatures = {
        algorithm.name
        for algorithm
        in CERTIFICATE_SIGNATURE_ALGORITHMS.values()
        if algorithm.classification == POST_QUANTUM
    }

    expected = {
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
    }

    for hash_family in ("SHA2", "SHAKE"):

        for parameter in (128, 192, 256):

            for variant in ("s", "f"):

                expected.add(
                    f"SLH-DSA-{hash_family}-"
                    f"{parameter}{variant}"
                )

    assert len(expected) == 15

    assert keys == expected

    assert signatures == expected
