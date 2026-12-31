from dataclasses import dataclass
from enum import Enum

from app.services.tls_certificate_metadata import (
    CertificateMetadata,
    MAX_CHAIN_CERTIFICATES,
)

from app.services.tls_certificate_intelligence import (
    assess_certificate_security,
)


class CertificateChainError(ValueError):
    pass


class ChainSource(str, Enum):

    OFFLINE_METADATA = "OFFLINE_METADATA"
    PEER_PRESENTED = "PEER_PRESENTED"


class ChainAlgorithmProfile(str, Enum):

    CLASSICAL_ONLY = "CLASSICAL_ONLY"
    MIXED = "MIXED"
    PQC_ONLY = "PQC_ONLY"
    UNKNOWN = "UNKNOWN"


def enum_value(value):

    return getattr(value, "value", value)


# ==========================================
# 1. Chain Evidence Validation
# ==========================================

def validate_chain(certificates):

    if type(certificates) not in (list, tuple):

        raise CertificateChainError(
            "INVALID_CHAIN_TYPE"
        )

    if not 1 <= len(certificates) <= MAX_CHAIN_CERTIFICATES:

        raise CertificateChainError(
            "INVALID_CHAIN_LENGTH"
        )

    if not all(
        isinstance(item, CertificateMetadata)
        for item in certificates
    ):

        raise CertificateChainError(
            "INVALID_CHAIN_CERTIFICATE"
        )

    fingerprints = [
        item.sha256_fingerprint.upper()
        for item in certificates
    ]

    if len(set(fingerprints)) != len(fingerprints):

        raise CertificateChainError(
            "DUPLICATE_CERTIFICATE"
        )

    return tuple(certificates)


# ==========================================
# 2. Certificate Position Assessment
# ==========================================

def classify_certificate_position(
    certificate,
    index,
    total,
):

    if index == 0:

        return "LEAF"

    if index == total - 1:

        if (
            certificate.subject is not None
            and certificate.subject == certificate.issuer
        ):

            return "SELF_ISSUED_TERMINAL_CANDIDATE"

        return "TERMINAL_ISSUER_CANDIDATE"

    return "INTERMEDIATE_CANDIDATE"


# ==========================================
# 3. Issuer Name Relationship
# ==========================================

def assess_issuer_relationship(
    certificate,
    issuer,
):

    if (
        certificate.issuer is None
        or issuer.subject is None
    ):

        return "NAME_EVIDENCE_UNAVAILABLE"

    if certificate.issuer == issuer.subject:

        return "DISPLAY_NAMES_MATCH"

    return "DISPLAY_NAMES_DIFFER"


# ==========================================
# 4. PQC Algorithm Classification
# ==========================================

def classify_chain_algorithms(certificates):

    classifications = set()

    for certificate in certificates:

        classifications.add(
            enum_value(
                certificate.public_key_classification
                .classification
            )
        )

        classifications.add(
            enum_value(
                certificate.signature_classification
                .classification
            )
        )

    if classifications == {"CLASSICAL"}:

        return ChainAlgorithmProfile.CLASSICAL_ONLY

    if classifications == {"POST_QUANTUM"}:

        return ChainAlgorithmProfile.PQC_ONLY

    if classifications == {
        "CLASSICAL",
        "POST_QUANTUM",
    }:

        return ChainAlgorithmProfile.MIXED

    return ChainAlgorithmProfile.UNKNOWN


# ==========================================
# 5. Per-Certificate Assessment
# ==========================================

@dataclass(frozen=True, slots=True)
class ChainCertificateAssessment:

    position: int

    role: str

    subject: str | None

    issuer: str | None

    fingerprint: str

    public_key_algorithm: str

    signature_algorithm: str

    public_key_classification: str

    signature_classification: str

    public_key_nist_category: int | None

    signature_nist_category: int | None

    issuer_relationship: str

    self_issued_name_candidate: bool

    findings: tuple

    @property
    def security_status(self):

        statuses = {
            enum_value(item.status)
            for item in self.findings
        }

        for status in (
            "FAIL",
            "UNKNOWN",
            "WARNING",
            "PASS",
        ):

            if status in statuses:
                return status

        return "UNKNOWN"

    def to_dict(self):

        return {
            "position": self.position,
            "role": self.role,
            "subject": self.subject,
            "issuer": self.issuer,
            "sha256_fingerprint": self.fingerprint,
            "public_key_algorithm": (
                self.public_key_algorithm
            ),
            "signature_algorithm": (
                self.signature_algorithm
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
            "issuer_relationship": (
                self.issuer_relationship
            ),
            "self_issued_name_candidate": (
                self.self_issued_name_candidate
            ),
            "security_status": self.security_status,
            "ca_constraints": "NOT_ASSESSED",
            "signature_verification": "NOT_ASSESSED",
            "trust_anchor_status": "NOT_ASSESSED",
            "findings": [
                item.to_dict()
                for item in self.findings
            ],
        }


# ==========================================
# 6. Chain Intelligence Report
# ==========================================

@dataclass(frozen=True, slots=True)
class CertificateChainReport:

    source: ChainSource

    algorithm_profile: ChainAlgorithmProfile

    certificates: tuple[ChainCertificateAssessment, ...]

    @property
    def chain_length(self):

        return len(self.certificates)

    @property
    def pqc_public_keys(self):

        return sum(
            item.public_key_classification == "POST_QUANTUM"
            for item in self.certificates
        )

    @property
    def pqc_signatures(self):

        return sum(
            item.signature_classification == "POST_QUANTUM"
            for item in self.certificates
        )

    @property
    def classical_public_keys(self):

        return sum(
            item.public_key_classification == "CLASSICAL"
            for item in self.certificates
        )

    @property
    def classical_signatures(self):

        return sum(
            item.signature_classification == "CLASSICAL"
            for item in self.certificates
        )

    @property
    def classical_algorithms_observed(self):

        return bool(
            self.classical_public_keys
            or self.classical_signatures
        )

    @property
    def metadata_security_status(self):

        statuses = {
            item.security_status
            for item in self.certificates
        }

        for status in (
            "FAIL",
            "UNKNOWN",
            "WARNING",
            "PASS",
        ):

            if status in statuses:
                return status

        return "UNKNOWN"

    @property
    def recommendations(self):

        recommendations = [
            finding.recommendation
            for certificate in self.certificates
            for finding in certificate.findings
            if finding.recommendation is not None
        ]

        if self.classical_algorithms_observed:

            recommendations.append(
                "Evaluate observed classical algorithms "
                "as part of PQC migration planning."
            )

        if self.algorithm_profile is ChainAlgorithmProfile.UNKNOWN:

            recommendations.append(
                "Inspect unrecognized certificate algorithms."
            )

        if any(
            item.issuer_relationship == "DISPLAY_NAMES_DIFFER"
            for item in self.certificates
        ):

            recommendations.append(
                "Inspect certificate ordering and "
                "issuer relationships."
            )

        recommendations.append(
            "Validate the certification path using "
            "an explicitly configured trust store."
        )

        return tuple(dict.fromkeys(recommendations))

    def to_dict(self):

        return {
            "source": self.source.value,
            "chain_length": self.chain_length,
            "algorithm_profile": self.algorithm_profile.value,
            "metadata_security_status": (
                self.metadata_security_status
            ),
            "summary": {
                "pqc_public_keys": self.pqc_public_keys,
                "pqc_signatures": self.pqc_signatures,
                "classical_public_keys": (
                    self.classical_public_keys
                ),
                "classical_signatures": (
                    self.classical_signatures
                ),
                "unknown_public_keys": (
                    self.chain_length
                    - self.pqc_public_keys
                    - self.classical_public_keys
                ),
                "unknown_signatures": (
                    self.chain_length
                    - self.pqc_signatures
                    - self.classical_signatures
                ),
            },
            "classical_algorithms_observed": (
                self.classical_algorithms_observed
            ),
            "certificates": [
                item.to_dict()
                for item in self.certificates
            ],
            "recommendations": list(
                self.recommendations
            ),
            "chain_completeness": "NOT_ASSESSED",
            "certificate_trust": "NOT_ASSESSED",
            "hostname_verification": "NOT_ASSESSED",
            "revocation_status": "NOT_ASSESSED",
            "tls_authentication": "NOT_ASSESSED",
            "certificate_chain_readiness": "NOT_ASSESSED",
            "overall_pqc_readiness": "NOT_ASSESSED",
            "limitations": [
                "Certificate order is supplied by the caller.",
                "Certificate roles are positional candidates.",
                "Display name equality is not X.509 name "
                "or signature verification.",
                "Self-issued names do not establish "
                "self-signature validity or trust.",
                "Algorithm profiles include all observed "
                "certificate signatures, including possible "
                "trust anchor self-signatures.",
                "Algorithm classification does not establish "
                "certification-path or TLS authentication readiness.",
                "CA extensions and trust anchor constraints "
                "are not assessed.",
            ],
        }


# ==========================================
# 7. Unified Chain Assessment
# ==========================================

def assess_certificate_chain(
    certificates,
    *,
    source=ChainSource.OFFLINE_METADATA,
    now=None,
    policy=None,
):

    if not isinstance(source, ChainSource):

        raise CertificateChainError(
            "INVALID_CHAIN_SOURCE"
        )

    certificates = validate_chain(certificates)

    assessments = []

    for index, certificate in enumerate(certificates):

        security = assess_certificate_security(
            certificate,
            now=now,
            policy=policy,
        )

        findings = security.findings

        # SAN presence is a server leaf assessment.
        # Do not require DNS/IP SANs on CA candidates.
        if index > 0:

            findings = tuple(
                item
                for item in findings
                if item.finding_id != "IDENTITY_COVERAGE"
            )

        public_key = certificate.public_key_classification

        signature = certificate.signature_classification

        if index + 1 < len(certificates):

            relationship = assess_issuer_relationship(
                certificate,
                certificates[index + 1],
            )

        else:

            relationship = "NO_NEXT_CERTIFICATE"

        assessments.append(
            ChainCertificateAssessment(
                position=index,
                role=classify_certificate_position(
                    certificate,
                    index,
                    len(certificates),
                ),
                subject=certificate.subject,
                issuer=certificate.issuer,
                fingerprint=certificate.sha256_fingerprint,
                public_key_algorithm=(
                    certificate.public_key_algorithm
                ),
                signature_algorithm=(
                    certificate.signature_algorithm
                ),
                public_key_classification=enum_value(
                    public_key.classification
                ),
                signature_classification=enum_value(
                    signature.classification
                ),
                public_key_nist_category=(
                    public_key.nist_security_category
                ),
                signature_nist_category=(
                    signature.nist_security_category
                ),
                issuer_relationship=relationship,
                self_issued_name_candidate=(
                    certificate.subject is not None
                    and certificate.subject == certificate.issuer
                ),
                findings=findings,
            )
        )

    return CertificateChainReport(
        source=source,
        algorithm_profile=classify_chain_algorithms(
            certificates
        ),
        certificates=tuple(assessments),
    )
