from dataclasses import dataclass
from enum import Enum

from app.security.destination_pinning import (
    PinnedDestination,
)


SCHEMA_VERSION = "1.0"


class AssessmentModelError(ValueError):
    pass


class AssessmentSection(str, Enum):

    PROTOCOLS = "protocols"
    CIPHER_SUITES = "cipher_suites"
    CLASSICAL_GROUPS = "classical_groups"
    PQC_GROUPS = "pqc_groups"
    CERTIFICATES = "certificates"
    AUTHENTICATION = "authentication"


class SectionStatus(str, Enum):

    NOT_ASSESSED = "NOT_ASSESSED"
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    INCONCLUSIVE = "INCONCLUSIVE"
    FAILED = "FAILED"
    NOT_TESTED = "NOT_TESTED"


class AssessmentStatus(str, Enum):

    NOT_ASSESSED = "NOT_ASSESSED"
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    INCONCLUSIVE = "INCONCLUSIVE"


class SectionReason(str, Enum):

    ASSESSMENT_NOT_STARTED = "ASSESSMENT_NOT_STARTED"

    COVERAGE_COMPLETE = "COVERAGE_COMPLETE"

    COVERAGE_PARTIAL = "COVERAGE_PARTIAL"

    EVIDENCE_INCONCLUSIVE = "EVIDENCE_INCONCLUSIVE"

    EXECUTION_FAILED = "EXECUTION_FAILED"

    POLICY_EXCLUDED = "POLICY_EXCLUDED"

    NOT_LOCALLY_AVAILABLE = "NOT_LOCALLY_AVAILABLE"

    PROBE_LIMIT_REACHED = "PROBE_LIMIT_REACHED"

    DEADLINE_EXCEEDED = "DEADLINE_EXCEEDED"

    PUBLIC_EXECUTION_UNAVAILABLE = (
        "PUBLIC_EXECUTION_UNAVAILABLE"
    )


ALLOWED_SECTION_REASONS = {
    SectionStatus.NOT_ASSESSED: frozenset({
        SectionReason.ASSESSMENT_NOT_STARTED,
        SectionReason.PUBLIC_EXECUTION_UNAVAILABLE,
    }),
    SectionStatus.COMPLETE: frozenset({
        SectionReason.COVERAGE_COMPLETE,
    }),
    SectionStatus.PARTIAL: frozenset({
        SectionReason.COVERAGE_PARTIAL,
    }),
    SectionStatus.INCONCLUSIVE: frozenset({
        SectionReason.EVIDENCE_INCONCLUSIVE,
    }),
    SectionStatus.FAILED: frozenset({
        SectionReason.EXECUTION_FAILED,
    }),
    SectionStatus.NOT_TESTED: frozenset({
        SectionReason.POLICY_EXCLUDED,
        SectionReason.NOT_LOCALLY_AVAILABLE,
        SectionReason.PROBE_LIMIT_REACHED,
        SectionReason.DEADLINE_EXCEEDED,
        SectionReason.PUBLIC_EXECUTION_UNAVAILABLE,
    }),
}


@dataclass(frozen=True, slots=True)
class AssessmentSectionState:

    section: AssessmentSection

    status: SectionStatus = (
        SectionStatus.NOT_ASSESSED
    )

    reason: SectionReason = (
        SectionReason.ASSESSMENT_NOT_STARTED
    )

    def __post_init__(self):

        if not isinstance(
            self.section,
            AssessmentSection,
        ):

            raise AssessmentModelError(
                "INVALID_ASSESSMENT_SECTION"
            )

        if not isinstance(
            self.status,
            SectionStatus,
        ):

            raise AssessmentModelError(
                "INVALID_SECTION_STATUS"
            )

        if not isinstance(
            self.reason,
            SectionReason,
        ):

            raise AssessmentModelError(
                "INVALID_SECTION_REASON"
            )

        if self.reason not in (
            ALLOWED_SECTION_REASONS[self.status]
        ):

            raise AssessmentModelError(
                "INCONSISTENT_SECTION_STATE"
            )

    def to_dict(self):

        return {
            "section": self.section.value,
            "status": self.status.value,
            "reason_code": self.reason.value,
        }


@dataclass(frozen=True, slots=True)
class AssessmentCoverage:

    sections: tuple[AssessmentSectionState, ...]

    def __post_init__(self):

        if type(self.sections) is not tuple:

            raise AssessmentModelError(
                "INVALID_SECTIONS_TYPE"
            )

        if len(self.sections) != len(
            AssessmentSection
        ):

            raise AssessmentModelError(
                "INVALID_SECTION_COUNT"
            )

        if any(
            not isinstance(
                section,
                AssessmentSectionState,
            )
            for section in self.sections
        ):

            raise AssessmentModelError(
                "INVALID_SECTION_STATE"
            )

        identifiers = tuple(
            section.section
            for section in self.sections
        )

        if len(set(identifiers)) != len(
            identifiers
        ):

            raise AssessmentModelError(
                "DUPLICATE_ASSESSMENT_SECTION"
            )

        if set(identifiers) != set(
            AssessmentSection
        ):

            raise AssessmentModelError(
                "MISSING_ASSESSMENT_SECTION"
            )

    def count(self, status):

        if not isinstance(status, SectionStatus):

            raise AssessmentModelError(
                "INVALID_SECTION_STATUS"
            )

        return sum(
            section.status is status
            for section in self.sections
        )

    @property
    def status(self):

        total = len(self.sections)

        if self.count(
            SectionStatus.NOT_ASSESSED
        ) == total:

            return AssessmentStatus.NOT_ASSESSED

        if self.count(
            SectionStatus.COMPLETE
        ) == total:

            return AssessmentStatus.COMPLETE

        if (
            self.count(SectionStatus.COMPLETE)
            or self.count(SectionStatus.PARTIAL)
        ):

            return AssessmentStatus.PARTIAL

        return AssessmentStatus.INCONCLUSIVE

    def to_dict(self):

        return {
            "status": self.status.value,
            "total_sections": len(self.sections),
            "complete_sections": self.count(
                SectionStatus.COMPLETE
            ),
            "partial_sections": self.count(
                SectionStatus.PARTIAL
            ),
            "inconclusive_sections": self.count(
                SectionStatus.INCONCLUSIVE
            ),
            "failed_sections": self.count(
                SectionStatus.FAILED
            ),
            "not_tested_sections": self.count(
                SectionStatus.NOT_TESTED
            ),
            "not_assessed_sections": self.count(
                SectionStatus.NOT_ASSESSED
            ),
        }


def create_initial_coverage():

    return AssessmentCoverage(
        sections=tuple(
            AssessmentSectionState(
                section=section,
            )
            for section in AssessmentSection
        ),
    )


@dataclass(frozen=True, slots=True)
class UnifiedTLSAssessment:

    destination: PinnedDestination

    coverage: AssessmentCoverage

    def __post_init__(self):

        if not isinstance(
            self.destination,
            PinnedDestination,
        ):

            raise AssessmentModelError(
                "INVALID_PINNED_DESTINATION"
            )

        if not isinstance(
            self.coverage,
            AssessmentCoverage,
        ):

            raise AssessmentModelError(
                "INVALID_ASSESSMENT_COVERAGE"
            )

    def to_dict(self):

        destination = self.destination

        return {
            "schema_version": SCHEMA_VERSION,

            "source": "TLS_ASSESSMENT_MODEL",

            "destination": {
                "hostname": destination.hostname,
                "ip_address": destination.ip_address,
                "address_family": (
                    destination.address_family
                ),
                "port": destination.port,
            },

            "scan_summary": (
                self.coverage.to_dict()
            ),

            "sections": {
                section.section.value:
                    section.to_dict()
                for section in self.coverage.sections
            },

            "pqc_readiness": {
                "key_establishment": "NOT_ASSESSED",
                "server_authentication": "NOT_ASSESSED",
                "client_authentication": "NOT_ASSESSED",
                "certificate_chain": "NOT_ASSESSED",
                "overall": "NOT_ASSESSED",
            },

            "hndl_assessment": "NOT_ASSESSED",

            "security_findings": [],

            "recommendations": [],

            "privacy": {
                "persistent_storage_policy": "DISABLED",
                "session_secret_collection_policy": (
                    "PROHIBITED"
                ),
                "private_key_collection_policy": (
                    "PROHIBITED"
                ),
                "packet_capture_policy": "DISABLED",
            },

            "limitations": [
                "Coverage does not establish endpoint security.",
                "This model does not execute network probes.",
                "Section states do not independently verify evidence.",
                "Overall PQC readiness requires separate assessment.",
                "Results must be scoped to the pinned endpoint.",
            ],
        }


def create_initial_assessment(
    destination: PinnedDestination,
):

    return UnifiedTLSAssessment(
        destination=destination,
        coverage=create_initial_coverage(),
    )
