import json

from dataclasses import FrozenInstanceError

import pytest

from app.services.tls_authentication_policy import (
    TLS_SIGNATURE_SCHEMES,
    classify_tls_signature,
)

from app.services.tls_authentication_intelligence import (
    AuthenticationIntelligenceError,
    TLSAuthenticationEvidence,
    assess_tls_authentication,
)

from tests.test_tls_certificate_chain_intelligence import (
    make_certificate,
)


def make_evidence(**overrides):

    values = {
        "protocol": "TLSv1.3",
        "handshake_completed": True,
        "certificate_verified": True,
        "session_reused": False,
        "peer_signature_scheme": "rsa_pss_rsae_sha256",
        "certificate": make_certificate(),
    }

    values.update(overrides)

    return TLSAuthenticationEvidence(**values)


def assess(**overrides):

    return assess_tls_authentication(
        make_evidence(**overrides)
    )


# ==========================================
# 1. Signature classification: 14 tests
# ==========================================

@pytest.mark.parametrize(
    "name,key,classification",
    [
        ("rsa_pss_rsae_sha256", "RSA", "CLASSICAL"),
        ("rsa_pss_rsae_sha384", "RSA", "CLASSICAL"),
        ("rsa_pss_rsae_sha512", "RSA", "CLASSICAL"),
        ("rsa_pss_pss_sha256", "RSA-PSS", "CLASSICAL"),
        ("rsa_pss_pss_sha384", "RSA-PSS", "CLASSICAL"),
        ("rsa_pss_pss_sha512", "RSA-PSS", "CLASSICAL"),
        ("ecdsa_secp256r1_sha256", "EC", "CLASSICAL"),
        ("ecdsa_secp384r1_sha384", "EC", "CLASSICAL"),
        ("ecdsa_secp521r1_sha512", "EC", "CLASSICAL"),
        ("ed25519", "ED25519", "CLASSICAL"),
        ("ed448", "ED448", "CLASSICAL"),
        ("mldsa44", "ML-DSA-44", "POST_QUANTUM"),
        ("mldsa65", "ML-DSA-65", "POST_QUANTUM"),
        ("mldsa87", "ML-DSA-87", "POST_QUANTUM"),
    ],
)
def test_signature_classification(
    name,
    key,
    classification,
):

    result = classify_tls_signature(name)

    assert result.name == name

    assert result.certificate_key == key

    assert result.classification == classification


# ==========================================
# 2. Evidence validation: 8 tests
# ==========================================

@pytest.mark.parametrize(
    "overrides,reason",
    [
        (
            {"protocol": "TLSv1.2"},
            "PROTOCOL_OUTSIDE_ASSESSMENT_SCOPE",
        ),
        (
            {"handshake_completed": False},
            "HANDSHAKE_NOT_COMPLETED",
        ),
        (
            {"certificate_verified": False},
            "CERTIFICATE_NOT_VERIFIED",
        ),
        (
            {"session_reused": True},
            "RESUMED_SESSION",
        ),
        (
            {"certificate": None},
            "CERTIFICATE_EVIDENCE_UNAVAILABLE",
        ),
        (
            {"peer_signature_scheme": None},
            "SIGNATURE_EVIDENCE_UNAVAILABLE",
        ),
        (
            {"peer_signature_scheme": "unknown_scheme"},
            "SIGNATURE_SCHEME_NOT_ASSESSED",
        ),
        (
            {"peer_signature_scheme": "rsa_pkcs1_sha256"},
            "SIGNATURE_SCHEME_NOT_ASSESSED",
        ),
    ],
)
def test_unconfirmed_authentication(
    overrides,
    reason,
):

    report = assess(**overrides)

    assert report.authentication_confirmed is False

    assert report.classification == "UNKNOWN"

    assert report.reason_code == reason


# ==========================================
# 3. Certificate compatibility: 8 tests
# ==========================================

@pytest.mark.parametrize(
    "scheme,key,curve,expected",
    [
        (
            "rsa_pss_rsae_sha256",
            "RSA",
            None,
            "CONFIRMED",
        ),
        (
            "rsa_pss_pss_sha256",
            "RSA-PSS",
            None,
            "CONFIRMED",
        ),
        (
            "rsa_pss_rsae_sha256",
            "RSA-PSS",
            None,
            "EVIDENCE_MISMATCH",
        ),
        (
            "rsa_pss_pss_sha256",
            "RSA",
            None,
            "EVIDENCE_MISMATCH",
        ),
        (
            "ecdsa_secp256r1_sha256",
            "EC",
            "prime256v1",
            "CONFIRMED",
        ),
        (
            "ecdsa_secp256r1_sha256",
            "EC",
            "secp384r1",
            "EVIDENCE_MISMATCH",
        ),
        (
            "ecdsa_secp256r1_sha256",
            "EC",
            None,
            "INCONCLUSIVE",
        ),
        (
            "ed25519",
            "ED448",
            None,
            "EVIDENCE_MISMATCH",
        ),
    ],
)
def test_certificate_compatibility(
    scheme,
    key,
    curve,
    expected,
):

    report = assess(
        peer_signature_scheme=scheme,
        certificate=make_certificate(
            public_key_algorithm=key,
            public_key_curve=curve,
            public_key_bits=None,
            public_key_security_bits=None,
        ),
    )

    assert report.outcome.value == expected

    assert report.authentication_confirmed == (
        expected == "CONFIRMED"
    )


# ==========================================
# 4. PQC authentication: 6 tests
# ==========================================

@pytest.mark.parametrize(
    "scheme,key,category",
    [
        ("mldsa44", "ML-DSA-44", 2),
        ("mldsa65", "ML-DSA-65", 3),
        ("mldsa87", "ML-DSA-87", 5),
    ],
)
def test_pqc_authentication(
    scheme,
    key,
    category,
):

    report = assess(
        peer_signature_scheme=scheme,
        certificate=make_certificate(
            public_key_algorithm=key,
            signature_algorithm="RSA-SHA384",
            public_key_bits=None,
            public_key_security_bits=None,
        ),
    )

    assert report.authentication_confirmed

    assert report.classification == "POST_QUANTUM"

    assert report.nist_security_category == category

    assert (
        report.to_dict()["pqc_server_authentication"]
        == "OBSERVED"
    )


def test_pqc_variant_mismatch():

    report = assess(
        peer_signature_scheme="mldsa65",
        certificate=make_certificate(
            public_key_algorithm="ML-DSA-87",
        ),
    )

    assert report.outcome.value == "EVIDENCE_MISMATCH"

    assert not report.authentication_confirmed


def test_slh_dsa_provider_not_tls_evidence():

    report = assess(
        peer_signature_scheme="SLH-DSA-SHA2-128s",
        certificate=make_certificate(
            public_key_algorithm="SLH-DSA-SHA2-128s",
        ),
    )

    assert report.outcome.value == "INCONCLUSIVE"

    assert report.classification == "UNKNOWN"


def test_pqc_certificate_without_signature_evidence():

    report = assess(
        peer_signature_scheme=None,
        certificate=make_certificate(
            public_key_algorithm="ML-DSA-65",
            signature_algorithm="ML-DSA-65",
        ),
    )

    assert not report.authentication_confirmed

    assert report.classification == "UNKNOWN"


# ==========================================
# 5. Report integrity: 4 tests
# ==========================================

def test_report_privacy_and_readiness():

    report = assess()

    payload = report.to_dict()

    assert payload["server_authentication_confirmed"]

    assert (
        payload["server_authentication_classification"]
        == "CLASSICAL"
    )

    assert payload["pqc_server_authentication"] == "NOT_OBSERVED"

    for field in (
        "client_authentication",
        "certificate_chain_readiness",
        "overall_pqc_readiness",
    ):

        assert payload[field] == "NOT_ASSESSED"

    serialized = json.dumps(
        payload,
        allow_nan=False,
    )

    assert "PRIVATE KEY" not in serialized

    assert "BEGIN CERTIFICATE" not in serialized

    assert "session_secret" not in serialized


def test_invalid_boolean_evidence():

    with pytest.raises(
        AuthenticationIntelligenceError,
        match="INVALID_BOOLEAN_EVIDENCE",
    ):

        make_evidence(
            handshake_completed=1,
        )


def test_unsafe_signature_evidence():

    with pytest.raises(
        AuthenticationIntelligenceError,
        match="INVALID_SIGNATURE_EVIDENCE",
    ):

        make_evidence(
            peer_signature_scheme="mldsa65\ninvalid",
        )


def test_registry_and_report_immutable():

    assert len(TLS_SIGNATURE_SCHEMES) == 14

    with pytest.raises(TypeError):

        TLS_SIGNATURE_SCHEMES["invalid"] = None

    report = assess()

    with pytest.raises(FrozenInstanceError):

        report.classification = "POST_QUANTUM"
