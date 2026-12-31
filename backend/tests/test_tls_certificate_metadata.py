import json

from dataclasses import FrozenInstanceError

import pytest

from app.services.tls_certificate_metadata import (
    CertificateMetadataError,
    CertificateMetadata,
    CERTIFICATE_FIELDS,
    parse_certificate_metadata,
    parse_certificate_chain,
)


# ==========================================
# 1. Synthetic Certificate Fixture
# ==========================================

def make_certificate(**overrides):

    payload = {
        "version": 3,
        "subject": "CN=tls-lab.test",
        "issuer": "CN=TLS Lab Test CA",
        "common_name": "tls-lab.test",
        "serial_number": "01ab",
        "sha256_fingerprint": "ab" * 32,
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "public_key_algorithm": "RSA",
        "public_key_bits": 2048,
        "public_key_security_bits": 112,
        "public_key_curve": None,
        "signature_algorithm": "RSA-SHA256",
        "dns_sans": ["tls-lab.test"],
        "ip_sans": [],
    }

    payload.update(overrides)

    return payload


# ==========================================
# 2. Valid Metadata
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "algorithm, classification",
    (
        ("RSA", "CLASSICAL"),
        ("EC", "CLASSICAL"),
        ("ED25519", "CLASSICAL"),
        ("ML-DSA-65", "POST_QUANTUM"),
        ("SLH-DSA-SHA2-128s", "POST_QUANTUM"),
        ("UNKNOWN_ALGORITHM", "UNKNOWN"),
    ),
)
def test_valid_certificate_metadata(
    algorithm,
    classification,
):

    certificate = parse_certificate_metadata(
        make_certificate(
            public_key_algorithm=algorithm,
            public_key_bits=None,
            public_key_security_bits=None,
        )
    )

    assert isinstance(
        certificate,
        CertificateMetadata,
    )

    assert (
        certificate.public_key_classification
        .classification.value
        == classification
    )

    assert certificate.serial_number == "01AB"

    assert certificate.sha256_fingerprint == "AB" * 32

    assert certificate.dns_sans == ("tls-lab.test",)

    assert (
        certificate.signature_classification
        .classification.value
        == "CLASSICAL"
    )


# ==========================================
# 3. Invalid Schema and Types
# 8 tests
# ==========================================

@pytest.mark.parametrize(
    "field, value",
    (
        ("version", True),
        ("version", 4),
        ("public_key_bits", -1),
        ("public_key_bits", True),
        ("public_key_bits", 1048577),
        ("public_key_security_bits", 1025),
        ("serial_number", "not-hex"),
        ("sha256_fingerprint", "ab" * 31),
    ),
)
def test_invalid_certificate_fields(field, value):

    with pytest.raises(CertificateMetadataError):

        parse_certificate_metadata(
            make_certificate(
                **{field: value}
            )
        )


# ==========================================
# 4. Identity and Algorithm Safety
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "field, value",
    (
        ("subject", "CN=test\nInjected"),
        ("issuer", "CN=test\x00"),
        ("common_name", "a" * 254),
        ("subject", "a" * 2049),
        ("public_key_algorithm", "RSA:EC"),
        ("signature_algorithm", "ML-DSA-65\n"),
    ),
)
def test_unsafe_certificate_identity(field, value):

    with pytest.raises(CertificateMetadataError):

        parse_certificate_metadata(
            make_certificate(
                **{field: value}
            )
        )


# ==========================================
# 5. Validity Boundaries
# 5 tests
# ==========================================

@pytest.mark.parametrize(
    "field, value",
    (
        ("not_before", "2026-02-30T00:00:00Z"),
        ("not_before", "2026-01-01"),
        ("not_before", "2026-01-01T00:00:00+00:00"),
        ("not_after", "2025-01-01T00:00:00Z"),
        ("not_after", "2027-01-01T25:00:00Z"),
    ),
)
def test_invalid_certificate_validity(field, value):

    with pytest.raises(CertificateMetadataError):

        parse_certificate_metadata(
            make_certificate(
                **{field: value}
            )
        )


# ==========================================
# 6. SAN Validation
# 7 tests
# ==========================================

def test_dns_san_normalization():

    certificate = parse_certificate_metadata(
        make_certificate(
            dns_sans=[
                "TLS-LAB.TEST",
                "tls-lab.test",
                "*.example.com",
            ]
        )
    )

    assert certificate.dns_sans == (
        "tls-lab.test",
        "*.example.com",
    )


def test_ip_san_normalization():

    certificate = parse_certificate_metadata(
        make_certificate(
            ip_sans=[
                "192.0.2.1",
                "2001:0db8::1",
            ]
        )
    )

    assert certificate.ip_sans == (
        "192.0.2.1",
        "2001:db8::1",
    )


@pytest.mark.parametrize(
    "field, value",
    (
        ("dns_sans", ["bad..example.com"]),
        ("dns_sans", ["www.*.example.com"]),
        ("dns_sans", ["https://example.com"]),
        ("ip_sans", ["999.0.0.1"]),
        ("dns_sans", ["example.com"] * 101),
    ),
)
def test_invalid_san_entries(field, value):

    with pytest.raises(CertificateMetadataError):

        parse_certificate_metadata(
            make_certificate(
                **{field: value}
            )
        )


# ==========================================
# 7. Certificate Chain Boundaries
# 5 tests
# ==========================================

def test_valid_certificate_chain():

    chain = parse_certificate_chain([
        make_certificate(),
        make_certificate(
            subject="CN=TLS Lab Test CA",
            common_name="TLS Lab Test CA",
            serial_number="02",
        ),
    ])

    assert isinstance(chain, tuple)

    assert len(chain) == 2

    assert chain[1].serial_number == "02"


@pytest.mark.parametrize(
    "payload",
    (
        [],
        None,
        "invalid-chain",
        [make_certificate()] * 11,
    ),
)
def test_invalid_certificate_chain(payload):

    with pytest.raises(CertificateMetadataError):

        parse_certificate_chain(payload)


# ==========================================
# 8. Immutability and Privacy
# 3 tests
# ==========================================

def test_certificate_metadata_is_immutable():

    certificate = parse_certificate_metadata(
        make_certificate()
    )

    with pytest.raises(FrozenInstanceError):

        certificate.public_key_algorithm = "EC"


def test_strict_certificate_schema():

    unexpected = make_certificate(
        unexpected_field="SYNTHETIC_MARKER"
    )

    missing = make_certificate()

    del missing["issuer"]

    for payload in (
        unexpected,
        missing,
        None,
    ):

        with pytest.raises(CertificateMetadataError):

            parse_certificate_metadata(payload)


def test_certificate_report_schema_and_privacy():

    certificate = parse_certificate_metadata(
        make_certificate()
    )

    report = certificate.to_dict()

    assert set(report) == (
        CERTIFICATE_FIELDS
        | {
            "public_key_classification",
            "signature_classification",
        }
    )

    assert report["dns_sans"] == ["tls-lab.test"]

    assert report["ip_sans"] == []

    encoded = json.dumps(
        report,
        allow_nan=False,
    )

    assert isinstance(encoded, str)

    assert "private_key" not in report

    assert "session_secret" not in report

    assert "raw_certificate" not in report
