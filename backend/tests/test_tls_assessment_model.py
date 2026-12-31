import json

from dataclasses import FrozenInstanceError

import pytest

from app.security.destination_pinning import (
    PinnedDestination,
)

from app.services.tls_assessment_model import (
    AssessmentModelError,
    AssessmentSection,
    AssessmentSectionState,
    AssessmentCoverage,
    AssessmentStatus,
    SectionStatus,
    SectionReason,
    UnifiedTLSAssessment,
    create_initial_assessment,
    create_initial_coverage,
)


def make_destination():

    return PinnedDestination(
        hostname="example.com",
        ip_address="8.8.8.8",
        port=443,
    )


def make_coverage(status, reason):

    return AssessmentCoverage(
        sections=tuple(
            AssessmentSectionState(
                section=section,
                status=status,
                reason=reason,
            )
            for section in AssessmentSection
        ),
    )


# ==========================================
# 1. Initial section states: 6 tests
# ==========================================

@pytest.mark.parametrize(
    "section",
    tuple(AssessmentSection),
)
def test_initial_section_state(section):

    state = AssessmentSectionState(section)

    assert state.status is (
        SectionStatus.NOT_ASSESSED
    )

    assert state.reason is (
        SectionReason.ASSESSMENT_NOT_STARTED
    )

    assert state.to_dict() == {
        "section": section.value,
        "status": "NOT_ASSESSED",
        "reason_code": "ASSESSMENT_NOT_STARTED",
    }


# ==========================================
# 2. Valid state combinations: 6 tests
# ==========================================

@pytest.mark.parametrize(
    "status,reason",
    [
        (
            SectionStatus.NOT_ASSESSED,
            SectionReason.PUBLIC_EXECUTION_UNAVAILABLE,
        ),
        (
            SectionStatus.COMPLETE,
            SectionReason.COVERAGE_COMPLETE,
        ),
        (
            SectionStatus.PARTIAL,
            SectionReason.COVERAGE_PARTIAL,
        ),
        (
            SectionStatus.INCONCLUSIVE,
            SectionReason.EVIDENCE_INCONCLUSIVE,
        ),
        (
            SectionStatus.FAILED,
            SectionReason.EXECUTION_FAILED,
        ),
        (
            SectionStatus.NOT_TESTED,
            SectionReason.DEADLINE_EXCEEDED,
        ),
    ],
)
def test_valid_section_state(status, reason):

    state = AssessmentSectionState(
        section=AssessmentSection.PROTOCOLS,
        status=status,
        reason=reason,
    )

    assert state.status is status

    assert state.reason is reason


# ==========================================
# 3. Invalid section states: 8 tests
# ==========================================

@pytest.mark.parametrize(
    "section,status,reason",
    [
        (
            "protocols",
            SectionStatus.COMPLETE,
            SectionReason.COVERAGE_COMPLETE,
        ),
        (
            AssessmentSection.PROTOCOLS,
            "COMPLETE",
            SectionReason.COVERAGE_COMPLETE,
        ),
        (
            AssessmentSection.PROTOCOLS,
            SectionStatus.COMPLETE,
            "COVERAGE_COMPLETE",
        ),
        (
            AssessmentSection.PROTOCOLS,
            SectionStatus.COMPLETE,
            SectionReason.EXECUTION_FAILED,
        ),
        (
            AssessmentSection.PROTOCOLS,
            SectionStatus.NOT_TESTED,
            SectionReason.COVERAGE_COMPLETE,
        ),
        (
            AssessmentSection.PROTOCOLS,
            SectionStatus.FAILED,
            SectionReason.COVERAGE_PARTIAL,
        ),
        (
            AssessmentSection.PROTOCOLS,
            SectionStatus.NOT_ASSESSED,
            SectionReason.COVERAGE_COMPLETE,
        ),
        (
            AssessmentSection.PROTOCOLS,
            SectionStatus.PARTIAL,
            SectionReason.COVERAGE_COMPLETE,
        ),
    ],
)
def test_invalid_section_state(
    section,
    status,
    reason,
):

    with pytest.raises(AssessmentModelError):

        AssessmentSectionState(
            section=section,
            status=status,
            reason=reason,
        )


# ==========================================
# 4. Aggregate coverage: 6 tests
# ==========================================

@pytest.mark.parametrize(
    "status,reason,expected",
    [
        (
            SectionStatus.NOT_ASSESSED,
            SectionReason.ASSESSMENT_NOT_STARTED,
            AssessmentStatus.NOT_ASSESSED,
        ),
        (
            SectionStatus.COMPLETE,
            SectionReason.COVERAGE_COMPLETE,
            AssessmentStatus.COMPLETE,
        ),
        (
            SectionStatus.PARTIAL,
            SectionReason.COVERAGE_PARTIAL,
            AssessmentStatus.PARTIAL,
        ),
        (
            SectionStatus.INCONCLUSIVE,
            SectionReason.EVIDENCE_INCONCLUSIVE,
            AssessmentStatus.INCONCLUSIVE,
        ),
        (
            SectionStatus.FAILED,
            SectionReason.EXECUTION_FAILED,
            AssessmentStatus.INCONCLUSIVE,
        ),
        (
            SectionStatus.NOT_TESTED,
            SectionReason.PROBE_LIMIT_REACHED,
            AssessmentStatus.INCONCLUSIVE,
        ),
    ],
)
def test_aggregate_coverage(
    status,
    reason,
    expected,
):

    coverage = make_coverage(status, reason)

    assert coverage.status is expected

    assert coverage.count(status) == 6

    assert coverage.to_dict()[
        "total_sections"
    ] == 6


# ==========================================
# 5. Coverage integrity: 6 tests
# ==========================================

def test_reject_list_sections():

    coverage = create_initial_coverage()

    with pytest.raises(AssessmentModelError):

        AssessmentCoverage(
            sections=list(coverage.sections)
        )


def test_reject_empty_sections():

    with pytest.raises(AssessmentModelError):

        AssessmentCoverage(sections=())


def test_reject_missing_section():

    coverage = create_initial_coverage()

    with pytest.raises(AssessmentModelError):

        AssessmentCoverage(
            sections=coverage.sections[:-1]
        )


def test_reject_duplicate_section():

    coverage = create_initial_coverage()

    with pytest.raises(AssessmentModelError):

        AssessmentCoverage(
            sections=(
                coverage.sections[:-1]
                + (coverage.sections[0],)
            )
        )


def test_reject_invalid_section_object():

    coverage = create_initial_coverage()

    with pytest.raises(AssessmentModelError):

        AssessmentCoverage(
            sections=(
                coverage.sections[:-1]
                + ("invalid",)
            )
        )


def test_mixed_coverage_is_partial():

    coverage = create_initial_coverage()

    completed = AssessmentSectionState(
        section=AssessmentSection.PROTOCOLS,
        status=SectionStatus.COMPLETE,
        reason=SectionReason.COVERAGE_COMPLETE,
    )

    mixed = AssessmentCoverage(
        sections=(
            (completed,)
            + coverage.sections[1:]
        )
    )

    assert mixed.status is (
        AssessmentStatus.PARTIAL
    )

    assert mixed.count(
        SectionStatus.COMPLETE
    ) == 1

    assert mixed.count(
        SectionStatus.NOT_ASSESSED
    ) == 5


# ==========================================
# 6. Unified assessment integrity: 8 tests
# ==========================================

def test_initial_assessment_schema():

    report = create_initial_assessment(
        make_destination()
    ).to_dict()

    assert report["schema_version"] == "1.0"

    assert report["source"] == (
        "TLS_ASSESSMENT_MODEL"
    )

    assert report["scan_summary"]["status"] == (
        "NOT_ASSESSED"
    )

    assert len(report["sections"]) == 6


def test_destination_identity():

    report = create_initial_assessment(
        make_destination()
    ).to_dict()

    assert report["destination"] == {
        "hostname": "example.com",
        "ip_address": "8.8.8.8",
        "address_family": "IPv4",
        "port": 443,
    }


def test_reject_invalid_destination():

    with pytest.raises(AssessmentModelError):

        create_initial_assessment(
            "https://example.com"
        )


def test_reject_invalid_coverage():

    with pytest.raises(AssessmentModelError):

        UnifiedTLSAssessment(
            destination=make_destination(),
            coverage={},
        )


def test_assessment_is_immutable():

    assessment = create_initial_assessment(
        make_destination()
    )

    with pytest.raises(FrozenInstanceError):

        assessment.destination = None


def test_no_unverified_pqc_claims():

    report = create_initial_assessment(
        make_destination()
    ).to_dict()

    assert set(
        report["pqc_readiness"].values()
    ) == {"NOT_ASSESSED"}

    assert report["hndl_assessment"] == (
        "NOT_ASSESSED"
    )

    assert report["security_findings"] == []

    assert report["recommendations"] == []


def test_json_serialization():

    report = create_initial_assessment(
        make_destination()
    ).to_dict()

    encoded = json.dumps(
        report,
        allow_nan=False,
    )

    assert json.loads(encoded) == report


def test_privacy_policy_and_output_fields():

    report = create_initial_assessment(
        make_destination()
    ).to_dict()

    assert set(report) == {
        "schema_version",
        "source",
        "destination",
        "scan_summary",
        "sections",
        "pqc_readiness",
        "hndl_assessment",
        "security_findings",
        "recommendations",
        "privacy",
        "limitations",
    }

    assert report["privacy"] == {
        "persistent_storage_policy": "DISABLED",
        "session_secret_collection_policy": (
            "PROHIBITED"
        ),
        "private_key_collection_policy": (
            "PROHIBITED"
        ),
        "packet_capture_policy": "DISABLED",
    }
