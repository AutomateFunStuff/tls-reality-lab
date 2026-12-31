import json

from dataclasses import FrozenInstanceError
from datetime import datetime, timezone

import pytest

from app.services.tls_certificate_metadata import (
    parse_certificate_metadata,
)

from app.services.tls_certificate_chain_intelligence import (
    CertificateChainError,
    ChainSource,
    assess_certificate_chain,
)


NOW = datetime(
    2026, 12, 28,
    12, 0, 0,
    tzinfo=timezone.utc,
)


# ==========================================
# 1. Synthetic Certificate Fixtures
# ==========================================

def make_certificate(index=1, **overrides):

    payload = {
        "version": 3,
        "subject": f"CN=Certificate {index}",
        "issuer": f"CN=Certificate {index + 1}",
        "common_name": f"Certificate {index}",
        "serial_number": f"{index:08X}",
        "sha256_fingerprint": f"{index:064X}",
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-12-31T00:00:00Z",
        "public_key_algorithm": "RSA",
        "public_key_bits": 2048,
        "public_key_security_bits": 112,
        "public_key_curve": None,
        "signature_algorithm": "RSA-SHA256",
        "dns_sans": (
            ["tls-lab.test"] if index == 1 else []
        ),
        "ip_sans": [],
    }

    payload.update(overrides)

    return parse_certificate_metadata(payload)


def make_chain():

    return (
        make_certificate(1),
        make_certificate(2),
        make_certificate(
            3,
            issuer="CN=Certificate 3",
        ),
    )


def assess(chain=None, **kwargs):

    if chain is None:
        chain = make_chain()

    return assess_certificate_chain(
        chain,
        now=NOW,
        **kwargs,
    )


# ==========================================
# 2. Chain Input Validation
# 8 tests
# ==========================================

@pytest.mark.parametrize(
    "invalid_chain,reason",
    [
        (None, "INVALID_CHAIN_TYPE"),
        ("invalid", "INVALID_CHAIN_TYPE"),
        ({}, "INVALID_CHAIN_TYPE"),
        ([], "INVALID_CHAIN_LENGTH"),
        ([None], "INVALID_CHAIN_CERTIFICATE"),
        ([{}], "INVALID_CHAIN_CERTIFICATE"),
    ],
)
def test_invalid_chain(
    invalid_chain,
    reason,
):

    with pytest.raises(
        CertificateChainError,
        match=reason,
    ):

        assess_certificate_chain(
            invalid_chain,
            now=NOW,
        )


def test_chain_size_limit():

    chain = [
        make_certificate(index)
        for index in range(1, 12)
    ]

    with pytest.raises(
        CertificateChainError,
        match="INVALID_CHAIN_LENGTH",
    ):

        assess(chain)


def test_duplicate_certificate():

    certificate = make_certificate()

    with pytest.raises(
        CertificateChainError,
        match="DUPLICATE_CERTIFICATE",
    ):

        assess([
            certificate,
            certificate,
        ])


# ==========================================
# 3. Roles and Relationships
# 8 tests
# ==========================================

def test_single_leaf():

    report = assess([
        make_certificate(),
    ])

    assert report.chain_length == 1

    assert report.certificates[0].role == "LEAF"


def test_three_certificate_positions():

    report = assess()

    assert [
        item.role
        for item in report.certificates
    ] == [
        "LEAF",
        "INTERMEDIATE_CANDIDATE",
        "SELF_ISSUED_TERMINAL_CANDIDATE",
    ]


def test_terminal_issuer_candidate():

    report = assess([
        make_certificate(1),
        make_certificate(2),
    ])

    assert (
        report.certificates[-1].role
        == "TERMINAL_ISSUER_CANDIDATE"
    )


def test_matching_issuer_display_names():

    report = assess()

    assert (
        report.certificates[0].issuer_relationship
        == "DISPLAY_NAMES_MATCH"
    )


def test_mismatched_issuer_display_names():

    report = assess([
        make_certificate(
            1,
            issuer="CN=Different CA",
        ),
        make_certificate(2),
    ])

    assert (
        report.certificates[0].issuer_relationship
        == "DISPLAY_NAMES_DIFFER"
    )


def test_missing_issuer_name():

    report = assess([
        make_certificate(1, issuer=None),
        make_certificate(2),
    ])

    assert (
        report.certificates[0].issuer_relationship
        == "NAME_EVIDENCE_UNAVAILABLE"
    )


def test_terminal_relationship():

    report = assess()

    assert (
        report.certificates[-1].issuer_relationship
        == "NO_NEXT_CERTIFICATE"
    )


def test_self_issued_is_not_trusted():

    report = assess()

    terminal = report.certificates[-1]

    assert terminal.self_issued_name_candidate is True

    assert (
        terminal.to_dict()["trust_anchor_status"]
        == "NOT_ASSESSED"
    )


# ==========================================
# 4. Chain Security Findings
# 8 tests
# ==========================================

def test_classical_chain_security():

    report = assess()

    assert report.metadata_security_status == "PASS"


def test_ca_san_not_required():

    report = assess()

    for certificate in report.certificates[1:]:

        assert all(
            item.finding_id != "IDENTITY_COVERAGE"
            for item in certificate.findings
        )


def test_leaf_san_warning_retained():

    report = assess([
        make_certificate(1, dns_sans=[]),
        make_certificate(2),
    ])

    assert (
        report.certificates[0].security_status
        == "WARNING"
    )


def test_expired_intermediate():

    report = assess([
        make_certificate(1),
        make_certificate(
            2,
            not_after="2026-12-01T00:00:00Z",
        ),
    ])

    assert report.metadata_security_status == "FAIL"


def test_weak_intermediate_key():

    report = assess([
        make_certificate(1),
        make_certificate(
            2,
            public_key_bits=1024,
            public_key_security_bits=80,
        ),
    ])

    assert report.metadata_security_status == "FAIL"


def test_weak_certificate_signature():

    report = assess([
        make_certificate(
            1,
            signature_algorithm="RSA-SHA1",
        ),
        make_certificate(2),
    ])

    assert report.metadata_security_status == "FAIL"


def test_unknown_signature():

    report = assess([
        make_certificate(
            1,
            signature_algorithm="UNKNOWN_ALGORITHM",
        ),
        make_certificate(2),
    ])

    assert report.metadata_security_status == "UNKNOWN"


def test_expiration_warning():

    report = assess([
        make_certificate(
            1,
            not_after="2027-01-01T00:00:00Z",
        ),
        make_certificate(2),
    ])

    assert report.metadata_security_status == "WARNING"


# ==========================================
# 5. PQC Classification
# 10 tests
# ==========================================

@pytest.mark.parametrize(
    "key,signature,expected",
    [
        (
            "RSA",
            "RSA-SHA256",
            "CLASSICAL_ONLY",
        ),
        (
            "EC",
            "ECDSA-SHA256",
            "CLASSICAL_ONLY",
        ),
        (
            "ED25519",
            "ED25519",
            "CLASSICAL_ONLY",
        ),
        (
            "ML-DSA-44",
            "RSA-SHA256",
            "MIXED",
        ),
        (
            "RSA",
            "ML-DSA-65",
            "MIXED",
        ),
        (
            "ML-DSA-44",
            "ML-DSA-65",
            "PQC_ONLY",
        ),
        (
            "ML-DSA-87",
            "ML-DSA-87",
            "PQC_ONLY",
        ),
        (
            "SLH-DSA-SHA2-128s",
            "ML-DSA-87",
            "PQC_ONLY",
        ),
        (
            "UNKNOWN_ALGORITHM",
            "ML-DSA-65",
            "UNKNOWN",
        ),
        (
            "ML-DSA-65",
            "UNKNOWN_ALGORITHM",
            "UNKNOWN",
        ),
    ],
)
def test_chain_algorithm_profiles(
    key,
    signature,
    expected,
):

    report = assess([
        make_certificate(
            public_key_algorithm=key,
            signature_algorithm=signature,
            public_key_bits=(
                2048 if key == "RSA" else None
            ),
            public_key_security_bits=(
                112 if key == "RSA" else None
            ),
        ),
    ])

    assert report.algorithm_profile.value == expected

    assert (
        report.to_dict()["overall_pqc_readiness"]
        == "NOT_ASSESSED"
    )


# ==========================================
# 6. Trust and Report Integrity
# 6 tests
# ==========================================

def test_peer_source_preserved():

    report = assess(
        source=ChainSource.PEER_PRESENTED,
    )

    assert (
        report.to_dict()["source"]
        == "PEER_PRESENTED"
    )


def test_unverified_source_rejected():

    with pytest.raises(
        CertificateChainError,
        match="INVALID_CHAIN_SOURCE",
    ):

        assess(
            source="VERIFIED_CHAIN",
        )


def test_mixed_chain_counts():

    report = assess([
        make_certificate(
            1,
            public_key_algorithm="ML-DSA-65",
            signature_algorithm="ML-DSA-87",
            public_key_bits=None,
            public_key_security_bits=None,
        ),
        make_certificate(
            2,
            public_key_algorithm="ML-DSA-87",
            signature_algorithm="RSA-SHA384",
            public_key_bits=None,
            public_key_security_bits=None,
        ),
        make_certificate(
            3,
            issuer="CN=Certificate 3",
        ),
    ])

    assert report.algorithm_profile.value == "MIXED"

    assert report.pqc_public_keys == 2

    assert report.pqc_signatures == 1

    assert report.classical_public_keys == 1

    assert report.classical_signatures == 2

    assert report.classical_algorithms_observed is True


def test_trust_never_inferred():

    payload = assess().to_dict()

    for field in (
        "chain_completeness",
        "certificate_trust",
        "hostname_verification",
        "revocation_status",
        "tls_authentication",
        "certificate_chain_readiness",
        "overall_pqc_readiness",
    ):

        assert payload[field] == "NOT_ASSESSED"


def test_report_immutable():

    report = assess()

    with pytest.raises(FrozenInstanceError):

        report.source = ChainSource.PEER_PRESENTED


def test_report_serialization_and_privacy():

    payload = assess().to_dict()

    serialized = json.dumps(
        payload,
        allow_nan=False,
    )

    assert payload["chain_length"] == 3

    assert len(payload["certificates"]) == 3

    assert len({
        item["sha256_fingerprint"]
        for item in payload["certificates"]
    }) == 3

    assert "BEGIN CERTIFICATE" not in serialized

    assert "PRIVATE KEY" not in serialized

    assert "session_secret" not in serialized

    assert len(payload["recommendations"]) == len(
        set(payload["recommendations"])
    )
