import math

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from enum import Enum

from app.services.tls_certificate_metadata import (
    CertificateMetadata,
)


# ==========================================
# 1. Assessment Policy
# ==========================================

class CertificateIntelligenceError(ValueError):
    pass


class FindingStatus(str, Enum):

    PASS = "PASS"
    WARNING = "WARNING"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"


APPROVED_EC_CURVES = {
    "prime256v1": 256,
    "secp256r1": 256,
    "P-256": 256,
    "secp384r1": 384,
    "P-384": 384,
    "secp521r1": 521,
    "P-521": 521,
}


APPROVED_SIGNATURE_DIGESTS = frozenset({
    "SHA256",
    "SHA384",
    "SHA512",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
})


@dataclass(frozen=True, slots=True)
class CertificateSecurityPolicy:

    expiration_warning_days: int = 30

    minimum_rsa_bits: int = 2048

    minimum_classical_security_bits: int = 112

    def __post_init__(self):

        if (
            type(self.expiration_warning_days) is not int
            or not 1 <= self.expiration_warning_days <= 365
        ):
            raise CertificateIntelligenceError(
                "INVALID_EXPIRATION_POLICY"
            )

        if (
            type(self.minimum_rsa_bits) is not int
            or not 2048 <= self.minimum_rsa_bits <= 16384
        ):
            raise CertificateIntelligenceError(
                "INVALID_RSA_POLICY"
            )

        if (
            type(self.minimum_classical_security_bits) is not int
            or not 112
                <= self.minimum_classical_security_bits
                <= 256
        ):
            raise CertificateIntelligenceError(
                "INVALID_SECURITY_STRENGTH_POLICY"
            )


# ==========================================
# 2. Immutable Security Finding
# ==========================================

@dataclass(frozen=True, slots=True)
class CertificateSecurityFinding:

    finding_id: str

    status: FindingStatus

    reason_code: str

    message: str

    recommendation: str | None = None

    def to_dict(self):

        return {
            "finding_id": self.finding_id,
            "status": self.status.value,
            "reason_code": self.reason_code,
            "message": self.message,
            "recommendation": self.recommendation,
        }


# ==========================================
# 3. Immutable Security Report
# ==========================================

@dataclass(frozen=True, slots=True)
class CertificateSecurityReport:

    assessed_at: str

    seconds_until_expiration: float

    certificate_lifetime_days: float

    public_key_classification: str

    signature_classification: str

    public_key_nist_category: int | None

    signature_nist_category: int | None

    pqc_algorithm_profile: str

    findings: tuple[CertificateSecurityFinding, ...]

    @property
    def overall_status(self):

        statuses = {
            finding.status
            for finding in self.findings
        }

        for status in (
            FindingStatus.FAIL,
            FindingStatus.UNKNOWN,
            FindingStatus.WARNING,
            FindingStatus.PASS,
        ):

            if status in statuses:
                return status.value

        return "UNKNOWN"

    @property
    def recommendations(self):

        return tuple(dict.fromkeys(
            finding.recommendation
            for finding in self.findings
            if finding.recommendation is not None
        ))

    def to_dict(self):

        return {
            "source": "CERTIFICATE_METADATA_ASSESSMENT",
            "assessed_at": self.assessed_at,
            "overall_status": self.overall_status,
            "seconds_until_expiration": (
                self.seconds_until_expiration
            ),
            "certificate_lifetime_days": (
                self.certificate_lifetime_days
            ),
            "public_key_classification": (
                self.public_key_classification
            ),
            "signature_classification": (
                self.signature_classification
            ),
            "public_key_nist_category": (
                self.public_key_nist_category
            ),
            "signature_nist_category": (
                self.signature_nist_category
            ),
            "pqc_algorithm_profile": (
                self.pqc_algorithm_profile
            ),
            "summary": {
                status.value: sum(
                    finding.status is status
                    for finding in self.findings
                )
                for status in FindingStatus
            },
            "findings": [
                finding.to_dict()
                for finding in self.findings
            ],
            "recommendations": list(
                self.recommendations
            ),
            "certificate_trust": "NOT_ASSESSED",
            "hostname_verification": "NOT_ASSESSED",
            "revocation_status": "NOT_ASSESSED",
            "tls_authentication": "NOT_ASSESSED",
            "certificate_chain_readiness": "NOT_ASSESSED",
            "overall_pqc_readiness": "NOT_ASSESSED",
            "limitations": [
                "Assessment uses certificate metadata only.",
                "Algorithm recognition does not prove "
                "cryptographic signature verification.",
                "SAN presence does not establish "
                "hostname verification.",
                "PQC certificate algorithms do not prove "
                "successful PQC TLS authentication.",
            ],
        }


# ==========================================
# 4. Assessment Helpers
# ==========================================

def enum_value(value):

    return getattr(value, "value", value)


def normalize_timestamp(value):

    if isinstance(value, str):

        try:
            value = datetime.fromisoformat(value)

        except ValueError:
            raise CertificateIntelligenceError(
                "INVALID_TIMESTAMP"
            ) from None

    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):

        raise CertificateIntelligenceError(
            "TIMEZONE_REQUIRED"
        )

    return value.astimezone(timezone.utc)


def finding(
    finding_id,
    status,
    reason_code,
    message,
    recommendation=None,
):

    return CertificateSecurityFinding(
        finding_id=finding_id,
        status=status,
        reason_code=reason_code,
        message=message,
        recommendation=recommendation,
    )


# ==========================================
# 5. Certificate Validity Assessment
# ==========================================

def assess_validity(
    certificate,
    now,
    policy,
):

    not_before = normalize_timestamp(
        certificate.not_before
    )

    not_after = normalize_timestamp(
        certificate.not_after
    )

    if not_after <= not_before:

        return finding(
            "VALIDITY",
            FindingStatus.FAIL,
            "INVALID_VALIDITY_INTERVAL",
            "Certificate validity interval is invalid.",
            "Replace the certificate.",
        )

    if now < not_before:

        return finding(
            "VALIDITY",
            FindingStatus.FAIL,
            "CERTIFICATE_NOT_YET_VALID",
            "Certificate is not yet valid.",
            "Verify deployment time and system clocks.",
        )

    if now > not_after:

        return finding(
            "VALIDITY",
            FindingStatus.FAIL,
            "CERTIFICATE_EXPIRED",
            "Certificate has expired.",
            "Renew and deploy a valid certificate.",
        )

    remaining = not_after - now

    if remaining <= timedelta(
        days=policy.expiration_warning_days
    ):

        return finding(
            "VALIDITY",
            FindingStatus.WARNING,
            "CERTIFICATE_EXPIRING_SOON",
            "Certificate is approaching expiration.",
            "Schedule certificate renewal before expiration.",
        )

    return finding(
        "VALIDITY",
        FindingStatus.PASS,
        "CERTIFICATE_WITHIN_VALIDITY_PERIOD",
        "Certificate is within its validity period.",
    )


# ==========================================
# 6. Public-Key Strength Assessment
# ==========================================

def assess_public_key(
    certificate,
    policy,
):

    algorithm = certificate.public_key_classification

    classification = enum_value(
        algorithm.classification
    )

    family = enum_value(algorithm.family)

    bits = certificate.public_key_bits

    security_bits = (
        certificate.public_key_security_bits
    )

    if classification == "UNKNOWN":

        return finding(
            "PUBLIC_KEY",
            FindingStatus.UNKNOWN,
            "UNKNOWN_PUBLIC_KEY_ALGORITHM",
            "Public-key algorithm is not recognized.",
            "Inspect the public-key algorithm manually.",
        )

    if algorithm.legacy:

        return finding(
            "PUBLIC_KEY",
            FindingStatus.FAIL,
            "LEGACY_PUBLIC_KEY_ALGORITHM",
            "Public key uses a legacy algorithm.",
            "Replace the legacy public-key algorithm.",
        )

    if classification == "POST_QUANTUM":

        if algorithm.nist_security_category not in (
            1, 2, 3, 4, 5
        ):

            return finding(
                "PUBLIC_KEY",
                FindingStatus.UNKNOWN,
                "PQC_CATEGORY_UNAVAILABLE",
                "PQC security category is unavailable.",
            )

        return finding(
            "PUBLIC_KEY",
            FindingStatus.PASS,
            "RECOGNIZED_PQC_PUBLIC_KEY",
            "A recognized post-quantum public-key "
            "algorithm is present.",
        )

    if classification != "CLASSICAL":

        return finding(
            "PUBLIC_KEY",
            FindingStatus.UNKNOWN,
            "UNASSESSED_PUBLIC_KEY_CLASSIFICATION",
            "Public-key classification is not assessed.",
        )

    if family == "RSA":

        if type(bits) is not int or bits <= 0:

            return finding(
                "PUBLIC_KEY",
                FindingStatus.UNKNOWN,
                "RSA_KEY_SIZE_UNAVAILABLE",
                "RSA key size is unavailable.",
            )

        if bits < policy.minimum_rsa_bits:

            return finding(
                "PUBLIC_KEY",
                FindingStatus.FAIL,
                "RSA_KEY_TOO_SMALL",
                "RSA key is below the configured minimum.",
                "Replace the RSA key with an approved key size.",
            )

        if algorithm.name == "RSA-PSS":

            return finding(
                "PUBLIC_KEY",
                FindingStatus.UNKNOWN,
                "RSA_PSS_KEY_PARAMETERS_NOT_ASSESSED",
                "RSA-PSS key restrictions are not assessed.",
            )

    elif family == "EC":

        expected_bits = APPROVED_EC_CURVES.get(
            certificate.public_key_curve
        )

        if expected_bits is None:

            return finding(
                "PUBLIC_KEY",
                FindingStatus.UNKNOWN,
                "EC_CURVE_NOT_RECOGNIZED",
                "EC curve is not in the approved registry.",
                "Review the elliptic curve and its parameters.",
            )

        if bits != expected_bits:

            return finding(
                "PUBLIC_KEY",
                FindingStatus.UNKNOWN,
                "EC_KEY_SIZE_INCONSISTENT",
                "EC key size does not match the recognized curve.",
            )

    elif family == "EDDSA":

        if algorithm.name not in (
            "ED25519",
            "ED448",
        ):

            return finding(
                "PUBLIC_KEY",
                FindingStatus.UNKNOWN,
                "EDDSA_ALGORITHM_NOT_RECOGNIZED",
                "EdDSA variant is not recognized.",
            )

    else:

        return finding(
            "PUBLIC_KEY",
            FindingStatus.UNKNOWN,
            "PUBLIC_KEY_FAMILY_NOT_ASSESSED",
            "Public-key family is not assessed.",
        )

    if (
        type(security_bits) is not int
        or security_bits <= 0
    ):

        return finding(
            "PUBLIC_KEY",
            FindingStatus.UNKNOWN,
            "SECURITY_BITS_UNAVAILABLE",
            "Classical security strength is unavailable.",
        )

    if (
        security_bits
        < policy.minimum_classical_security_bits
    ):

        return finding(
            "PUBLIC_KEY",
            FindingStatus.FAIL,
            "INSUFFICIENT_CLASSICAL_SECURITY",
            "Reported classical security strength is "
            "below the configured minimum.",
            "Replace the public key with a stronger algorithm "
            "or approved key size.",
        )

    return finding(
        "PUBLIC_KEY",
        FindingStatus.PASS,
        "ACCEPTABLE_CLASSICAL_PUBLIC_KEY",
        "Public-key metadata meets the configured "
        "classical security policy.",
    )


# ==========================================
# 7. Certificate Signature Assessment
# ==========================================

def assess_signature(certificate):

    algorithm = certificate.signature_classification

    classification = enum_value(
        algorithm.classification
    )

    family = enum_value(algorithm.family)

    digest = enum_value(algorithm.digest)

    if classification == "UNKNOWN":

        return finding(
            "CERTIFICATE_SIGNATURE",
            FindingStatus.UNKNOWN,
            "UNKNOWN_SIGNATURE_ALGORITHM",
            "Certificate signature algorithm is unknown.",
            "Inspect the certificate signature manually.",
        )

    if digest in ("MD5", "SHA1"):

        return finding(
            "CERTIFICATE_SIGNATURE",
            FindingStatus.FAIL,
            "WEAK_SIGNATURE_DIGEST",
            "Certificate uses a weak signature digest.",
            "Reissue the certificate using an approved "
            "signature algorithm.",
        )

    if algorithm.legacy:

        return finding(
            "CERTIFICATE_SIGNATURE",
            FindingStatus.FAIL,
            "LEGACY_SIGNATURE_ALGORITHM",
            "Certificate uses a legacy signature algorithm.",
            "Reissue the certificate using a modern algorithm.",
        )

    if family == "RSA_PSS":

        return finding(
            "CERTIFICATE_SIGNATURE",
            FindingStatus.UNKNOWN,
            "RSA_PSS_PARAMETERS_NOT_ASSESSED",
            "RSA-PSS digest, MGF and salt parameters "
            "are not available.",
            "Inspect RSA-PSS signature parameters.",
        )

    if classification == "POST_QUANTUM":

        return finding(
            "CERTIFICATE_SIGNATURE",
            FindingStatus.PASS,
            "RECOGNIZED_PQC_SIGNATURE",
            "A recognized post-quantum certificate "
            "signature algorithm is present.",
        )

    if (
        classification == "CLASSICAL"
        and (
            (
                family in ("RSA_PKCS1", "ECDSA")
                and digest in APPROVED_SIGNATURE_DIGESTS
            )
            or (
                family == "EDDSA"
                and algorithm.name in ("ED25519", "ED448")
            )
        )
    ):

        return finding(
            "CERTIFICATE_SIGNATURE",
            FindingStatus.PASS,
            "ACCEPTABLE_SIGNATURE_ALGORITHM",
            "Certificate signature algorithm meets "
            "the configured algorithm policy.",
        )

    return finding(
        "CERTIFICATE_SIGNATURE",
        FindingStatus.UNKNOWN,
        "SIGNATURE_PARAMETERS_NOT_ASSESSED",
        "Certificate signature parameters are not assessed.",
    )


# ==========================================
# 8. Identity Coverage Assessment
# ==========================================

def assess_identity(certificate):

    if not certificate.dns_sans and not certificate.ip_sans:

        return finding(
            "IDENTITY_COVERAGE",
            FindingStatus.WARNING,
            "DNS_IP_SAN_NOT_PRESENT",
            "No DNS or IP subject alternative names "
            "were observed.",
            "For TLS server certificates, include the "
            "required DNS or IP subject alternative names.",
        )

    return finding(
        "IDENTITY_COVERAGE",
        FindingStatus.PASS,
        "DNS_IP_SAN_PRESENT",
        "DNS or IP subject alternative names are present. "
        "Hostname matching is not assessed.",
    )


# ==========================================
# 9. PQC Algorithm Profile
# ==========================================

def classify_pqc_profile(
    public_key_classification,
    signature_classification,
):

    pair = (
        public_key_classification,
        signature_classification,
    )

    profiles = {
        ("CLASSICAL", "CLASSICAL"):
            "CLASSICAL_ONLY",

        ("POST_QUANTUM", "CLASSICAL"):
            "PQC_PUBLIC_KEY_CLASSICAL_SIGNATURE",

        ("CLASSICAL", "POST_QUANTUM"):
            "CLASSICAL_PUBLIC_KEY_PQC_SIGNATURE",

        ("POST_QUANTUM", "POST_QUANTUM"):
            "PQC_PUBLIC_KEY_AND_SIGNATURE",
    }

    return profiles.get(pair, "UNKNOWN")


def assess_pqc_algorithm(
    algorithm,
    finding_id,
):

    classification = enum_value(
        algorithm.classification
    )

    if classification == "POST_QUANTUM":

        return finding(
            finding_id,
            FindingStatus.PASS,
            "PQC_ALGORITHM_IDENTIFIED",
            "A recognized post-quantum algorithm "
            "is present in the certificate metadata.",
        )

    if classification == "CLASSICAL":

        return finding(
            finding_id,
            FindingStatus.PASS,
            "CLASSICAL_ALGORITHM_IDENTIFIED",
            "A classical algorithm is present. "
            "This finding confirms classification only.",
        )

    return finding(
        finding_id,
        FindingStatus.UNKNOWN,
        "PQC_CLASSIFICATION_UNKNOWN",
        "Algorithm classification is unavailable.",
    )


# ==========================================
# 10. Unified Certificate Assessment
# ==========================================

def assess_certificate_security(
    certificate,
    *,
    now=None,
    policy=None,
):

    if not isinstance(
        certificate,
        CertificateMetadata,
    ):

        raise CertificateIntelligenceError(
            "INVALID_CERTIFICATE_METADATA"
        )

    if policy is None:
        policy = CertificateSecurityPolicy()

    if not isinstance(
        policy,
        CertificateSecurityPolicy,
    ):

        raise CertificateIntelligenceError(
            "INVALID_CERTIFICATE_POLICY"
        )

    if now is None:
        now = datetime.now(timezone.utc)

    now = normalize_timestamp(now)

    not_before = normalize_timestamp(
        certificate.not_before
    )

    not_after = normalize_timestamp(
        certificate.not_after
    )

    public_key = certificate.public_key_classification

    signature = certificate.signature_classification

    key_classification = enum_value(
        public_key.classification
    )

    signature_classification = enum_value(
        signature.classification
    )

    findings = (
        assess_validity(
            certificate,
            now,
            policy,
        ),
        assess_public_key(
            certificate,
            policy,
        ),
        assess_signature(certificate),
        assess_identity(certificate),
        assess_pqc_algorithm(
            public_key,
            "PQC_PUBLIC_KEY",
        ),
        assess_pqc_algorithm(
            signature,
            "PQC_CERTIFICATE_SIGNATURE",
        ),
    )

    return CertificateSecurityReport(
        assessed_at=now.isoformat(),
        seconds_until_expiration=(
            not_after - now
        ).total_seconds(),
        certificate_lifetime_days=(
            not_after - not_before
        ).total_seconds() / 86400,
        public_key_classification=key_classification,
        signature_classification=signature_classification,
        public_key_nist_category=(
            public_key.nist_security_category
        ),
        signature_nist_category=(
            signature.nist_security_category
        ),
        pqc_algorithm_profile=classify_pqc_profile(
            key_classification,
            signature_classification,
        ),
        findings=findings,
    )
