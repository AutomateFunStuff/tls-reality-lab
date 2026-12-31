from dataclasses import dataclass
from enum import Enum

from app.services.tls_certificate_metadata import (
    CertificateMetadata,
)

from app.services.tls_authentication_policy import (
    classify_tls_signature,
    normalize_authentication_curve,
)


class AuthenticationIntelligenceError(ValueError):
    pass


class AuthenticationOutcome(str, Enum):

    CONFIRMED = "CONFIRMED"
    INCONCLUSIVE = "INCONCLUSIVE"
    CERTIFICATE_ERROR = "CERTIFICATE_ERROR"
    EVIDENCE_MISMATCH = "EVIDENCE_MISMATCH"
    NOT_ASSESSED = "NOT_ASSESSED"


@dataclass(frozen=True, slots=True)
class TLSAuthenticationEvidence:

    protocol: str
    handshake_completed: bool
    certificate_verified: bool
    session_reused: bool
    peer_signature_scheme: str | None
    certificate: CertificateMetadata | None

    def __post_init__(self):

        if (
            type(self.protocol) is not str
            or self.protocol not in (
                "TLSv1.2",
                "TLSv1.3",
                "UNKNOWN",
            )
        ):

            raise AuthenticationIntelligenceError(
                "INVALID_PROTOCOL"
            )

        for value in (
            self.handshake_completed,
            self.certificate_verified,
            self.session_reused,
        ):

            if type(value) is not bool:

                raise AuthenticationIntelligenceError(
                    "INVALID_BOOLEAN_EVIDENCE"
                )

        signature = self.peer_signature_scheme

        if signature is not None:

            if (
                type(signature) is not str
                or not 1 <= len(signature) <= 128
                or not signature.isascii()
                or not all(
                    char.isalnum() or char in "_-"
                    for char in signature
                )
            ):

                raise AuthenticationIntelligenceError(
                    "INVALID_SIGNATURE_EVIDENCE"
                )

        if (
            self.certificate is not None
            and not isinstance(
                self.certificate,
                CertificateMetadata,
            )
        ):

            raise AuthenticationIntelligenceError(
                "INVALID_CERTIFICATE_EVIDENCE"
            )


@dataclass(frozen=True, slots=True)
class TLSAuthenticationReport:

    outcome: AuthenticationOutcome
    reason_code: str
    protocol: str
    signature_scheme: str | None = None
    classification: str = "UNKNOWN"
    certificate_key_algorithm: str | None = None
    nist_security_category: int | None = None

    @property
    def authentication_confirmed(self):

        return (
            self.outcome
            is AuthenticationOutcome.CONFIRMED
        )

    def to_dict(self):

        return {
            "source": "TLS_AUTHENTICATION_EVIDENCE_ASSESSMENT",
            "protocol": self.protocol,
            "outcome": self.outcome.value,
            "reason_code": self.reason_code,
            "server_authentication_confirmed": (
                self.authentication_confirmed
            ),
            "server_handshake_signature": (
                self.signature_scheme
            ),
            "server_authentication_classification": (
                self.classification
            ),
            "certificate_key_algorithm": (
                self.certificate_key_algorithm
            ),
            "nist_security_category": (
                self.nist_security_category
            ),
            "pqc_server_authentication": (
                "OBSERVED"
                if (
                    self.authentication_confirmed
                    and self.classification == "POST_QUANTUM"
                )
                else "NOT_OBSERVED"
                if self.authentication_confirmed
                else "UNKNOWN"
            ),
            "client_authentication": "NOT_ASSESSED",
            "certificate_chain_readiness": "NOT_ASSESSED",
            "overall_pqc_readiness": "NOT_ASSESSED",
            "limitations": [
                "Assessment depends on supplied handshake evidence.",
                "This module does not independently execute TLS.",
                "Certificate issuer signatures are not "
                "TLS handshake signatures.",
                "Authentication classification alone does not "
                "establish overall PQC readiness.",
            ],
        }


def assess_tls_authentication(evidence):

    if not isinstance(
        evidence,
        TLSAuthenticationEvidence,
    ):

        raise AuthenticationIntelligenceError(
            "INVALID_AUTHENTICATION_EVIDENCE"
        )

    def result(outcome, reason, **kwargs):

        return TLSAuthenticationReport(
            outcome=outcome,
            reason_code=reason,
            protocol=evidence.protocol,
            **kwargs,
        )

    if evidence.protocol != "TLSv1.3":

        return result(
            AuthenticationOutcome.NOT_ASSESSED,
            "PROTOCOL_OUTSIDE_ASSESSMENT_SCOPE",
        )

    if not evidence.handshake_completed:

        return result(
            AuthenticationOutcome.INCONCLUSIVE,
            "HANDSHAKE_NOT_COMPLETED",
        )

    if not evidence.certificate_verified:

        return result(
            AuthenticationOutcome.CERTIFICATE_ERROR,
            "CERTIFICATE_NOT_VERIFIED",
        )

    if evidence.session_reused:

        return result(
            AuthenticationOutcome.INCONCLUSIVE,
            "RESUMED_SESSION",
        )

    if evidence.certificate is None:

        return result(
            AuthenticationOutcome.INCONCLUSIVE,
            "CERTIFICATE_EVIDENCE_UNAVAILABLE",
        )

    if evidence.peer_signature_scheme is None:

        return result(
            AuthenticationOutcome.INCONCLUSIVE,
            "SIGNATURE_EVIDENCE_UNAVAILABLE",
        )

    scheme = classify_tls_signature(
        evidence.peer_signature_scheme
    )

    if scheme is None:

        return result(
            AuthenticationOutcome.INCONCLUSIVE,
            "SIGNATURE_SCHEME_NOT_ASSESSED",
        )

    certificate = evidence.certificate

    key = certificate.public_key_classification

    if key.name != scheme.certificate_key:

        return result(
            AuthenticationOutcome.EVIDENCE_MISMATCH,
            "SIGNATURE_KEY_ALGORITHM_MISMATCH",
            signature_scheme=scheme.name,
            certificate_key_algorithm=key.name,
        )

    if scheme.required_curve is not None:

        curve = normalize_authentication_curve(
            certificate.public_key_curve
        )

        if curve is None:

            return result(
                AuthenticationOutcome.INCONCLUSIVE,
                "CERTIFICATE_CURVE_UNAVAILABLE",
            )

        if curve != scheme.required_curve:

            return result(
                AuthenticationOutcome.EVIDENCE_MISMATCH,
                "SIGNATURE_CURVE_MISMATCH",
                signature_scheme=scheme.name,
                certificate_key_algorithm=key.name,
            )

    return result(
        AuthenticationOutcome.CONFIRMED,
        "HANDSHAKE_AUTHENTICATION_EVIDENCE_CONFIRMED",
        signature_scheme=scheme.name,
        classification=scheme.classification,
        certificate_key_algorithm=key.name,
        nist_security_category=(
            scheme.nist_security_category
        ),
    )
