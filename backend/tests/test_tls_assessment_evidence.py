import json

from dataclasses import (
    replace,
    FrozenInstanceError,
)

import pytest

from app.security.destination_pinning import (
    PinnedDestination,
)

from app.services.tls_assessment_model import (
    AssessmentSection,
    SectionStatus,
    SectionReason,
)

from app.services.tls_assessment_evidence import (
    AssessmentEvidence,
    AssessmentEvidenceError,
    aggregate_tls_evidence,
    normalize_section_state,
    validate_report_destination,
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


SECTIONS = (
    AssessmentSection.PROTOCOLS,
    AssessmentSection.CIPHER_SUITES,
    AssessmentSection.CLASSICAL_GROUPS,
    AssessmentSection.PQC_GROUPS,
)


def make_destination():

    return PinnedDestination(
        hostname="example.com",
        ip_address="8.8.8.8",
        port=443,
    )


def make_report(section):

    destination = make_destination()

    common = {
        "hostname": destination.hostname,
        "ip_address": destination.ip_address,
        "address_family": destination.address_family,
        "port": destination.port,
        "duration_seconds": 0.01,
    }

    if section is AssessmentSection.PROTOCOLS:

        return TLSProtocolScanReport(
            **common,
            results=(),
        )

    if section is AssessmentSection.CIPHER_SUITES:

        return CipherScanReport(
            **common,
            local_cipher_count=0,
            findings=(),
        )

    if section is AssessmentSection.CLASSICAL_GROUPS:

        return TLSGroupScanReport(
            **common,
            local_group_count=0,
            approved_groups=(),
            unavailable_groups=(),
            findings=(),
        )

    if section is AssessmentSection.PQC_GROUPS:

        return PQCScanReport(
            **common,
            local_group_count=0,
            findings=(),
        )

    raise AssertionError("Unknown test section")


# ==========================================
# 1. Typed report acceptance: 4 tests
# ==========================================

@pytest.mark.parametrize("section", SECTIONS)
def test_accept_typed_report(section):

    report = make_report(section)

    evidence = aggregate_tls_evidence(
        make_destination(),
        **{section.value: report},
    )

    assert getattr(
        evidence,
        section.value,
    ) is report


# ==========================================
# 2. Destination mismatch: 16 tests
# ==========================================

@pytest.mark.parametrize("section", SECTIONS)
@pytest.mark.parametrize(
    "field,value",
    [
        ("hostname", "different.example.com"),
        ("ip_address", "1.1.1.1"),
        ("address_family", "IPv6"),
        ("port", 8443),
    ],
)
def test_reject_destination_mismatch(
    section,
    field,
    value,
):

    report = replace(
        make_report(section),
        **{field: value},
    )

    with pytest.raises(
        AssessmentEvidenceError,
        match="REPORT_DESTINATION_MISMATCH",
    ):

        aggregate_tls_evidence(
            make_destination(),
            **{section.value: report},
        )


# ==========================================
# 3. Invalid report types: 4 tests
# ==========================================

@pytest.mark.parametrize("section", SECTIONS)
def test_reject_untyped_report(section):

    with pytest.raises(
        AssessmentEvidenceError,
        match="SCANNER_REPORT_TYPE_MISMATCH",
    ):

        aggregate_tls_evidence(
            make_destination(),
            **{section.value: {}},
        )


# ==========================================
# 4. Invalid report provenance: 4 tests
# ==========================================

@pytest.mark.parametrize("section", SECTIONS)
def test_reject_invalid_report_source(section):

    report = replace(
        make_report(section),
        source="SYNTHETIC_REPORT",
    )

    with pytest.raises(
        AssessmentEvidenceError,
        match="INVALID_REPORT_SOURCE",
    ):

        aggregate_tls_evidence(
            make_destination(),
            **{section.value: report},
        )


# ==========================================
# 5. Missing scanner evidence: 4 tests
# ==========================================

@pytest.mark.parametrize("section", SECTIONS)
def test_missing_report_not_assessed(section):

    state = normalize_section_state(
        section,
        None,
    )

    assert state.status is (
        SectionStatus.NOT_ASSESSED
    )

    assert state.reason is (
        SectionReason.ASSESSMENT_NOT_STARTED
    )


# ==========================================
# 6. Empty report normalization: 4 tests
# ==========================================

@pytest.mark.parametrize("section", SECTIONS)
def test_empty_report_is_inconclusive(section):

    state = normalize_section_state(
        section,
        make_report(section),
    )

    assert state.status is (
        SectionStatus.INCONCLUSIVE
    )

    assert state.reason is (
        SectionReason.EVIDENCE_INCONCLUSIVE
    )


# ==========================================
# 7. Aggregation integrity: 4 tests
# ==========================================

def test_public_execution_remains_unavailable():

    evidence = aggregate_tls_evidence(
        make_destination(),
    )

    report = evidence.to_dict()

    for section in (
        "certificates",
        "authentication",
    ):

        assert report["sections"][section] == {
            "section": section,
            "status": "NOT_ASSESSED",
            "reason_code":
                "PUBLIC_EXECUTION_UNAVAILABLE",
        }

        assert report["evidence"][section] is None


def test_evidence_collection_is_immutable():

    evidence = aggregate_tls_evidence(
        make_destination(),
    )

    with pytest.raises(FrozenInstanceError):

        evidence.protocols = None


def test_aggregated_json_serialization():

    evidence = aggregate_tls_evidence(
        make_destination(),
        **{
            section.value: make_report(section)
            for section in SECTIONS
        },
    )

    report = evidence.to_dict()

    assert report["source"] == (
        "TLS_ASSESSMENT_EVIDENCE_AGGREGATION"
    )

    assert len(report["evidence"]) == 6

    assert report["scan_summary"]["status"] == (
        "INCONCLUSIVE"
    )

    encoded = json.dumps(
        report,
        allow_nan=False,
    )

    assert json.loads(encoded) == report


def test_no_unverified_security_claims():

    evidence = aggregate_tls_evidence(
        make_destination(),
        pqc_groups=make_report(
            AssessmentSection.PQC_GROUPS
        ),
    )

    report = evidence.to_dict()

    assert set(
        report["pqc_readiness"].values()
    ) == {"NOT_ASSESSED"}

    assert report["hndl_assessment"] == (
        "NOT_ASSESSED"
    )

    assert report["security_findings"] == []

    assert report["recommendations"] == []
