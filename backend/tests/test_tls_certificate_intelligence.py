import json

from datetime import datetime, timedelta, timezone

import pytest

from app.services.tls_certificate_metadata import (
    parse_certificate_metadata,
)

from app.services.tls_certificate_intelligence import (
    CertificateIntelligenceError,
    CertificateSecurityPolicy,
    assess_certificate_security,
)


# ==========================================
# 1. Deterministic Certificate Fixture
# ==========================================

NOW = datetime(
    2026, 12, 28,
    12, 0, 0,
    tzinfo=timezone.utc,
)


def timestamp(value):

    return value.isoformat().replace(
        "+00:00",
        "Z",
    )


def make_certificate(**overrides):

    payload = {
        "version": 3,
        "subject": "CN=tls-lab.test",
        "issuer": "CN=TLS Lab Test CA",
        "common_name": "tls-lab.test",
        "serial_number": "1234ABCD",
        "sha256_fingerprint": "A" * 64,
        "not_before": timestamp(
            NOW - timedelta(days=30)
        ),
        "not_after": timestamp(
            NOW + timedelta(days=90)
        ),
        "public_key_algorithm": "RSA",
        "public_key_bits": 2048,
        "public_key_security_bits": 112,
        "public_key_curve": None,
        "signature_algorithm": "RSA-SHA256",
        "dns_sans": ["tls-lab.test"],
        "ip_sans": [],
    }

    payload.update(overrides)

    return parse_certificate_metadata(payload)


def assess(**overrides):

    return assess_certificate_security(
        make_certificate(**overrides),
        now=NOW,
    )


def get_finding(report, finding_id):

    return next(
        item
        for item in report.findings
        if item.finding_id == finding_id
    )


# ==========================================
# 2. Validity and Expiration
# 10 tests
# ==========================================

@pytest.mark.parametrize(
    "start_days,end_days,status,reason",
    [
        (-90, 90, "PASS",
         "CERTIFICATE_WITHIN_VALIDITY_PERIOD"),

        (-90, 31, "PASS",
         "CERTIFICATE_WITHIN_VALIDITY_PERIOD"),

        (-90, 30, "WARNING",
         "CERTIFICATE_EXPIRING_SOON"),

        (-90, 15, "WARNING",
         "CERTIFICATE_EXPIRING_SOON"),

        (-90, 1, "WARNING",
         "CERTIFICATE_EXPIRING_SOON"),

        (-90, 0, "WARNING",
         "CERTIFICATE_EXPIRING_SOON"),

        (-90, -1, "FAIL",
         "CERTIFICATE_EXPIRED"),

        (-90, -30, "FAIL",
         "CERTIFICATE_EXPIRED"),

        (1, 90, "FAIL",
         "CERTIFICATE_NOT_YET_VALID"),

        (0, 90, "PASS",
         "CERTIFICATE_WITHIN_VALIDITY_PERIOD"),
    ],
)
def test_certificate_validity(
    start_days,
    end_days,
    status,
    reason,
):

    report = assess(
        not_before=timestamp(
            NOW + timedelta(days=start_days)
        ),
        not_after=timestamp(
            NOW + timedelta(days=end_days)
        ),
    )

    result = get_finding(
        report,
        "VALIDITY",
    )

    assert result.status.value == status

    assert result.reason_code == reason

    assert (
        report.seconds_until_expiration
        == end_days * 86400
    )


# ==========================================
# 3. Public-Key Security
# 10 tests
# ==========================================

@pytest.mark.parametrize(
    "algorithm,bits,security_bits,curve,status,reason",
    [
        ("RSA", 1024, 80, None,
         "FAIL", "RSA_KEY_TOO_SMALL"),

        ("RSA", 2048, 112, None,
         "PASS", "ACCEPTABLE_CLASSICAL_PUBLIC_KEY"),

        ("RSA", 3072, 128, None,
         "PASS", "ACCEPTABLE_CLASSICAL_PUBLIC_KEY"),

        ("RSA", 4096, 152, None,
         "PASS", "ACCEPTABLE_CLASSICAL_PUBLIC_KEY"),

        ("EC", 256, 128, "prime256v1",
         "PASS", "ACCEPTABLE_CLASSICAL_PUBLIC_KEY"),

        ("EC", 384, 192, "secp384r1",
         "PASS", "ACCEPTABLE_CLASSICAL_PUBLIC_KEY"),

        ("EC", 521, 256, "secp521r1",
         "PASS", "ACCEPTABLE_CLASSICAL_PUBLIC_KEY"),

        ("ED25519", 256, 128, None,
         "PASS", "ACCEPTABLE_CLASSICAL_PUBLIC_KEY"),

        ("DSA", 2048, 112, None,
         "FAIL", "LEGACY_PUBLIC_KEY_ALGORITHM"),

        ("RSA", 2048, None, None,
         "UNKNOWN", "SECURITY_BITS_UNAVAILABLE"),
    ],
)
def test_public_key_security(
    algorithm,
    bits,
    security_bits,
    curve,
    status,
    reason,
):

    report = assess(
        public_key_algorithm=algorithm,
        public_key_bits=bits,
        public_key_security_bits=security_bits,
        public_key_curve=curve,
    )

    result = get_finding(
        report,
        "PUBLIC_KEY",
    )

    assert result.status.value == status

    assert result.reason_code == reason


# ==========================================
# 4. Certificate Signature Security
# 8 tests
# ==========================================

@pytest.mark.parametrize(
    "algorithm,status,reason",
    [
        ("RSA-SHA256", "PASS",
         "ACCEPTABLE_SIGNATURE_ALGORITHM"),

        ("RSA-SHA384", "PASS",
         "ACCEPTABLE_SIGNATURE_ALGORITHM"),

        ("ecdsa-with-SHA256", "PASS",
         "ACCEPTABLE_SIGNATURE_ALGORITHM"),

        ("ED25519", "PASS",
         "ACCEPTABLE_SIGNATURE_ALGORITHM"),

        ("sha1WithRSAEncryption", "FAIL",
         "WEAK_SIGNATURE_DIGEST"),

        ("md5WithRSAEncryption", "FAIL",
         "WEAK_SIGNATURE_DIGEST"),

        ("rsassaPss", "UNKNOWN",
         "RSA_PSS_PARAMETERS_NOT_ASSESSED"),

        ("1.2.3.4.999", "UNKNOWN",
         "UNKNOWN_SIGNATURE_ALGORITHM"),
    ],
)
def test_signature_security(
    algorithm,
    status,
    reason,
):

    report = assess(
        signature_algorithm=algorithm,
    )

    result = get_finding(
        report,
        "CERTIFICATE_SIGNATURE",
    )

    assert result.status.value == status

    assert result.reason_code == reason


# ==========================================
# 5. PQC Algorithm Profiles
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "key,signature,key_category,sig_category,profile",
    [
        (
            "RSA",
            "RSA-SHA256",
            None,
            None,
            "CLASSICAL_ONLY",
        ),
        (
            "ML-DSA-44",
            "RSA-SHA256",
            2,
            None,
            "PQC_PUBLIC_KEY_CLASSICAL_SIGNATURE",
        ),
        (
            "RSA",
            "ML-DSA-65",
            None,
            3,
            "CLASSICAL_PUBLIC_KEY_PQC_SIGNATURE",
        ),
        (
            "ML-DSA-65",
            "ML-DSA-65",
            3,
            3,
            "PQC_PUBLIC_KEY_AND_SIGNATURE",
        ),
        (
            "ML-DSA-87",
            "SLH-DSA-SHA2-128s",
            5,
            1,
            "PQC_PUBLIC_KEY_AND_SIGNATURE",
        ),
        (
            "1.2.3.4.999",
            "ML-DSA-65",
            None,
            3,
            "UNKNOWN",
        ),
    ],
)
def test_pqc_algorithm_profiles(
    key,
    signature,
    key_category,
    sig_category,
    profile,
):

    report = assess(
        public_key_algorithm=key,
        signature_algorithm=signature,
        public_key_bits=(
            2048 if key == "RSA" else None
        ),
        public_key_security_bits=(
            112 if key == "RSA" else None
        ),
    )

    assert report.pqc_algorithm_profile == profile

    assert (
        report.public_key_nist_category
        == key_category
    )

    assert (
        report.signature_nist_category
        == sig_category
    )

    assert (
        report.to_dict()["overall_pqc_readiness"]
        == "NOT_ASSESSED"
    )


# ==========================================
# 6. Identity and Report Integrity
# 6 tests
# ==========================================

def test_dns_san_presence():

    report = assess()

    result = get_finding(
        report,
        "IDENTITY_COVERAGE",
    )

    assert result.status.value == "PASS"

    assert (
        result.reason_code
        == "DNS_IP_SAN_PRESENT"
    )


def test_ip_only_san_presence():

    report = assess(
        dns_sans=[],
        ip_sans=["192.0.2.10"],
    )

    result = get_finding(
        report,
        "IDENTITY_COVERAGE",
    )

    assert result.status.value == "PASS"


def test_missing_san_warning():

    report = assess(
        dns_sans=[],
        ip_sans=[],
    )

    result = get_finding(
        report,
        "IDENTITY_COVERAGE",
    )

    assert result.status.value == "WARNING"

    assert (
        result.reason_code
        == "DNS_IP_SAN_NOT_PRESENT"
    )


def test_report_integrity_and_privacy():

    report = assess()

    payload = report.to_dict()

    assert payload["overall_status"] == "PASS"

    assert payload["summary"] == {
        "PASS": 6,
        "WARNING": 0,
        "FAIL": 0,
        "UNKNOWN": 0,
    }

    assert len(payload["findings"]) == 6

    assert len({
        item["finding_id"]
        for item in payload["findings"]
    }) == 6

    for field in (
        "certificate_trust",
        "hostname_verification",
        "revocation_status",
        "tls_authentication",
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


def test_naive_assessment_time_rejected():

    with pytest.raises(
        CertificateIntelligenceError,
        match="TIMEZONE_REQUIRED",
    ):

        assess_certificate_security(
            make_certificate(),
            now=datetime(2026, 12, 28),
        )


def test_custom_security_policy():

    certificate = make_certificate()

    report = assess_certificate_security(
        certificate,
        now=NOW,
        policy=CertificateSecurityPolicy(
            minimum_rsa_bits=3072,
            expiration_warning_days=120,
        ),
    )

    assert report.overall_status == "FAIL"

    assert get_finding(
        report,
        "PUBLIC_KEY",
    ).reason_code == "RSA_KEY_TOO_SMALL"

    assert get_finding(
        report,
        "VALIDITY",
    ).status.value == "WARNING"
