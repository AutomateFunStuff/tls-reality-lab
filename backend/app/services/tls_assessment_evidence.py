from dataclasses import dataclass
from types import MappingProxyType

from app.security.destination_pinning import (
    PinnedDestination,
)

from app.services.tls_assessment_model import (
    AssessmentSection,
    AssessmentSectionState,
    AssessmentCoverage,
    SectionStatus,
    SectionReason,
    UnifiedTLSAssessment,
)

from app.services.tls_protocol_scanner import (
    TLSProtocolScanReport,
)

from app.services.tls_cipher_scanner import (
    CipherScanReport,
)

from app.services.tls_group_scanner import (
    TLSGroupScanReport,
)

from app.services.tls_pqc_scanner import (
    PQCScanReport,
)


class AssessmentEvidenceError(ValueError):
    pass


REPORT_TYPES = MappingProxyType({
    AssessmentSection.PROTOCOLS:
        TLSProtocolScanReport,

    AssessmentSection.CIPHER_SUITES:
        CipherScanReport,

    AssessmentSection.CLASSICAL_GROUPS:
        TLSGroupScanReport,

    AssessmentSection.PQC_GROUPS:
        PQCScanReport,
})


STATUS_MAPPING = MappingProxyType({
    "COMPLETE": (
        SectionStatus.COMPLETE,
        SectionReason.COVERAGE_COMPLETE,
    ),

    "PARTIAL": (
        SectionStatus.PARTIAL,
        SectionReason.COVERAGE_PARTIAL,
    ),

    "INCONCLUSIVE": (
        SectionStatus.INCONCLUSIVE,
        SectionReason.EVIDENCE_INCONCLUSIVE,
    ),
})


# ==========================================
# 1. Destination consistency
# ==========================================

def validate_report_destination(
    destination,
    report,
):

    if type(destination) is not PinnedDestination:

        raise AssessmentEvidenceError(
            "INVALID_PINNED_DESTINATION"
        )

    if type(report) not in REPORT_TYPES.values():

        raise AssessmentEvidenceError(
            "INVALID_SCANNER_REPORT"
        )

    expected = (
        destination.hostname,
        destination.ip_address,
        destination.address_family,
        destination.port,
    )

    observed = (
        report.hostname,
        report.ip_address,
        report.address_family,
        report.port,
    )

    if (
        any(type(value) is not str
            for value in observed[:3])
        or type(observed[3]) is not int
        or observed != expected
    ):

        raise AssessmentEvidenceError(
            "REPORT_DESTINATION_MISMATCH"
        )

    if report.source != "LIVE_TLS_PROBE":

        raise AssessmentEvidenceError(
            "INVALID_REPORT_SOURCE"
        )


# ==========================================
# 2. Normalize section coverage
# ==========================================

def normalize_section_state(
    section,
    report,
):

    if type(section) is not AssessmentSection:

        raise AssessmentEvidenceError(
            "INVALID_ASSESSMENT_SECTION"
        )

    if section not in REPORT_TYPES:

        if report is not None:

            raise AssessmentEvidenceError(
                "UNSUPPORTED_EVIDENCE_SECTION"
            )

        return AssessmentSectionState(
            section=section,
            status=SectionStatus.NOT_ASSESSED,
            reason=(
                SectionReason
                .PUBLIC_EXECUTION_UNAVAILABLE
            ),
        )

    if report is None:

        return AssessmentSectionState(
            section=section,
        )

    if type(report) is not REPORT_TYPES[section]:

        raise AssessmentEvidenceError(
            "SCANNER_REPORT_TYPE_MISMATCH"
        )

    if section is AssessmentSection.PROTOCOLS:

        raw_status = report.status

    else:

        raw_status = report.coverage_status

    # A section with no attempted candidates may
    # have several different exclusion reasons.
    # Do not invent a single cause.

    if raw_status == "NOT_TESTED":

        return AssessmentSectionState(
            section=section,
            status=SectionStatus.INCONCLUSIVE,
            reason=(
                SectionReason.EVIDENCE_INCONCLUSIVE
            ),
        )

    if raw_status not in STATUS_MAPPING:

        raise AssessmentEvidenceError(
            "INVALID_SCANNER_COVERAGE_STATUS"
        )

    status, reason = STATUS_MAPPING[raw_status]

    return AssessmentSectionState(
        section=section,
        status=status,
        reason=reason,
    )


# ==========================================
# 3. Immutable typed evidence collection
# ==========================================

@dataclass(frozen=True, slots=True)
class AssessmentEvidence:

    destination: PinnedDestination

    protocols: TLSProtocolScanReport | None = None

    cipher_suites: CipherScanReport | None = None

    classical_groups: TLSGroupScanReport | None = None

    pqc_groups: PQCScanReport | None = None

    def __post_init__(self):

        if type(self.destination) is not PinnedDestination:

            raise AssessmentEvidenceError(
                "INVALID_PINNED_DESTINATION"
            )

        for section, report in self.reports():

            if report is None:

                continue

            if type(report) is not REPORT_TYPES[section]:

                raise AssessmentEvidenceError(
                    "SCANNER_REPORT_TYPE_MISMATCH"
                )

            validate_report_destination(
                self.destination,
                report,
            )

    def reports(self):

        return (
            (
                AssessmentSection.PROTOCOLS,
                self.protocols,
            ),
            (
                AssessmentSection.CIPHER_SUITES,
                self.cipher_suites,
            ),
            (
                AssessmentSection.CLASSICAL_GROUPS,
                self.classical_groups,
            ),
            (
                AssessmentSection.PQC_GROUPS,
                self.pqc_groups,
            ),
        )

    def build_coverage(self):

        reports = dict(self.reports())

        return AssessmentCoverage(
            sections=tuple(
                normalize_section_state(
                    section,
                    reports.get(section),
                )
                for section in AssessmentSection
            ),
        )

    def build_assessment(self):

        return UnifiedTLSAssessment(
            destination=self.destination,
            coverage=self.build_coverage(),
        )

    def to_dict(self):

        assessment = (
            self.build_assessment().to_dict()
        )

        assessment["source"] = (
            "TLS_ASSESSMENT_EVIDENCE_AGGREGATION"
        )

        assessment["evidence"] = {
            section.value: (
                report.to_dict()
                if report is not None
                else None
            )
            for section, report in self.reports()
        }

        assessment["evidence"]["certificates"] = None

        assessment["evidence"]["authentication"] = None

        assessment["limitations"].extend([
            "Evidence is supplied by existing scanner reports.",
            "Aggregation does not independently execute TLS.",
            "Separate probes may represent different TLS connections.",
            "Public certificate and authentication execution is unavailable.",
            "Scanner coverage is not a security verdict.",
        ])

        return assessment


def aggregate_tls_evidence(
    destination,
    *,
    protocols=None,
    cipher_suites=None,
    classical_groups=None,
    pqc_groups=None,
):

    return AssessmentEvidence(
        destination=destination,
        protocols=protocols,
        cipher_suites=cipher_suites,
        classical_groups=classical_groups,
        pqc_groups=pqc_groups,
    )
