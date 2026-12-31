import json

from unittest.mock import Mock

import pytest

import app.services.tls_pqc_scanner as scanner

from app.security.destination_pinning import (
    PinnedDestination,
)

from app.services.openssl_groups import (
    OpenSSLGroupInventory,
    parse_tls_groups,
)

from app.services.scan_budget import (
    ScanBudget,
    ScanBudgetConfig,
    ScanBudgetExhausted,
    BudgetReason,
)

from app.services.tls_pqc_policy import (
    APPROVED_PQC_GROUPS,
)

from app.services.tls_pqc_scanner import (
    PQCScannerError,
    scan_pinned_pqc,
    scan_tls_pqc,
    wait_for_pqc_probe,
)

from app.services.tls_pqc_intelligence import (
    PQCNegotiationOutcome,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
)


TLS13 = TLSProtocol.TLS13

GROUP_NAMES = tuple(
    group.name
    for group in APPROVED_PQC_GROUPS
)


def make_inventory(names):

    return OpenSSLGroupInventory(
        tls_groups=(
            parse_tls_groups(":".join(names))
            if names
            else ()
        ),
        provider_kems=(),
    )


def make_probe(name):

    diagnostics = (
        "CONNECTION ESTABLISHED\n"
        "Protocol version: TLSv1.3\n"
        "Ciphersuite: TLS_AES_256_GCM_SHA384\n"
        "Verification: OK\n"
        f"Negotiated TLS1.3 group: {name}\n"
    )

    return TLSProbeResult(
        protocol=TLS13,
        status=TLSProbeStatus.COMPLETED,
        returncode=0,
        duration_seconds=0.02,
        diagnostic_output=diagnostics.encode(),
    )


@pytest.fixture
def lab(monkeypatch):

    now = [100.0]

    def clock():

        return now[0]

    def sleep(seconds):

        now[0] += seconds + 0.000001

    monkeypatch.setattr(
        scanner.time,
        "sleep",
        sleep,
    )

    destination = PinnedDestination(
        hostname="www.example.com",
        ip_address="8.8.8.8",
        port=443,
    )

    inventory = Mock(
        return_value=make_inventory(
            GROUP_NAMES
        )
    )

    monkeypatch.setattr(
        scanner,
        "detect_openssl_groups",
        inventory,
    )

    prepare = Mock(
        return_value=destination
    )

    monkeypatch.setattr(
        scanner,
        "prepare_destination",
        prepare,
    )

    def execute(
        destination,
        protocol,
        group_name,
        *,
        budget,
        binary=None,
        ca_bundle=None,
    ):

        with budget.probe():

            return make_probe(group_name)

    executor = Mock(side_effect=execute)

    monkeypatch.setattr(
        scanner,
        "execute_pqc_probe",
        executor,
    )

    def new_budget(**options):

        return ScanBudget(
            ScanBudgetConfig(**options),
            clock=clock,
        )

    return {
        "now": now,
        "destination": destination,
        "inventory": inventory,
        "prepare": prepare,
        "executor": executor,
        "new_budget": new_budget,
    }


def run_scan(lab, **options):

    budget = options.pop(
        "budget",
        None,
    )

    if budget is None:

        budget = lab["new_budget"]()

    return scan_pinned_pqc(
        lab["destination"],
        budget=budget,
        **options,
    )


# ==========================================
# 1. Exact Group Negotiation
# 6 tests
# ==========================================

@pytest.mark.parametrize("name", GROUP_NAMES)
def test_exact_negotiation(lab, name):

    report = run_scan(lab)

    finding = next(
        item
        for item in report.findings
        if item.requested_group == name
    )

    assert finding.negotiation_confirmed

    assert finding.negotiated_group == name

    assert finding.certificate_verification == (
        "VERIFIED"
    )

    assert finding.overall_pqc_readiness == (
        "NOT_ASSESSED"
    )


# ==========================================
# 2. Budget-Limited Coverage
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "limit",
    range(1, 7),
)
def test_probe_limits(lab, limit):

    budget = lab["new_budget"](
        max_probes=limit
    )

    report = run_scan(
        lab,
        budget=budget,
    )

    assert report.approved_candidates == 6

    assert report.tested_candidates == limit

    assert report.negotiated_candidates == limit

    assert report.not_tested_candidates == (
        6 - limit
    )

    assert report.coverage_percent == round(
        limit / 6 * 100,
        2,
    )

    assert lab["executor"].call_count == limit

    for finding in report.findings[limit:]:

        assert finding.outcome is (
            PQCNegotiationOutcome.NOT_TESTED
        )

        assert finding.reason_code == (
            "PROBE_LIMIT_REACHED"
        )


# ==========================================
# 3. Unavailable Local Groups
# 6 tests
# ==========================================

@pytest.mark.parametrize("missing", GROUP_NAMES)
def test_unavailable_group(lab, missing):

    lab["inventory"].return_value = (
        make_inventory(
            tuple(
                name
                for name in GROUP_NAMES
                if name != missing
            )
        )
    )

    report = run_scan(lab)

    assert report.approved_candidates == 6

    assert report.tested_candidates == 5

    assert report.unavailable_groups == (
        missing,
    )

    finding = next(
        item
        for item in report.findings
        if item.requested_group == missing
    )

    assert finding.outcome is (
        PQCNegotiationOutcome.NOT_TESTED
    )

    assert finding.reason_code == (
        "NOT_LOCALLY_AVAILABLE"
    )


# ==========================================
# 4. Policy Exclusions
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "hybrid,standalone,expected",
    [
        (True, False, 3),
        (False, True, 3),
        (False, False, 0),
    ],
)
def test_policy_exclusion(
    lab,
    hybrid,
    standalone,
    expected,
):

    report = run_scan(
        lab,
        include_hybrid=hybrid,
        include_standalone=standalone,
    )

    assert report.tested_candidates == expected

    assert report.approved_candidates == 6

    assert lab["executor"].call_count == expected

    for finding in report.findings:

        if not finding.negotiation_confirmed:

            assert finding.reason_code == (
                "POLICY_EXCLUDED"
            )


# ==========================================
# 5. Execution Failures
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "status,expected",
    [
        (
            TLSProbeStatus.TIMEOUT,
            PQCNegotiationOutcome.TIMEOUT,
        ),
        (
            TLSProbeStatus.OUTPUT_LIMIT,
            PQCNegotiationOutcome.OUTPUT_LIMIT,
        ),
        (
            TLSProbeStatus.EXECUTION_FAILED,
            PQCNegotiationOutcome.EXECUTION_FAILED,
        ),
    ],
)
def test_execution_failure(
    lab,
    status,
    expected,
):

    def execute(*args, budget, **kwargs):

        with budget.probe():

            return TLSProbeResult(
                protocol=TLS13,
                status=status,
            )

    lab["executor"].side_effect = execute

    report = run_scan(lab)

    assert report.tested_candidates == 6

    assert report.negotiated_candidates == 0

    assert report.unconfirmed_candidates == 6

    assert not report.pqc_key_establishment_observed

    assert all(
        finding.outcome is expected
        for finding in report.findings
    )


# ==========================================
# 6. Budget Safety
# 4 tests
# ==========================================

def test_expired_deadline(lab):

    budget = lab["new_budget"](
        scan_timeout=1.0
    )

    lab["now"][0] += 2.0

    report = run_scan(
        lab,
        budget=budget,
    )

    assert report.tested_candidates == 0

    assert all(
        finding.reason_code
        == "DEADLINE_EXCEEDED"
        for finding in report.findings
    )

    lab["executor"].assert_not_called()


def test_active_probe(lab):

    budget = lab["new_budget"]()

    with budget.probe():

        report = run_scan(
            lab,
            budget=budget,
        )

    assert report.tested_candidates == 0

    assert all(
        finding.reason_code == "PROBE_ACTIVE"
        for finding in report.findings
    )


def test_rate_interval_wait(lab):

    budget = lab["new_budget"](
        min_interval=0.5
    )

    with budget.probe():
        pass

    started = lab["now"][0]

    wait_for_pqc_probe(budget)

    assert lab["now"][0] - started >= 0.5


def test_interval_exceeds_deadline(lab):

    budget = lab["new_budget"](
        scan_timeout=0.1,
        min_interval=0.5,
    )

    with budget.probe():
        pass

    with pytest.raises(
        ScanBudgetExhausted
    ) as error:

        wait_for_pqc_probe(budget)

    assert error.value.reason is (
        BudgetReason.DEADLINE_EXCEEDED
    )


# ==========================================
# 7. Invalid Configuration
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "options",
    [
        {"budget": None},
        {"budget": "invalid"},
        {"include_hybrid": 1},
        {"include_standalone": "true"},
    ],
)
def test_invalid_configuration(lab, options):

    arguments = {
        "budget": lab["new_budget"]()
    }

    arguments.update(options)

    with pytest.raises(PQCScannerError):

        scan_pinned_pqc(
            lab["destination"],
            **arguments,
        )

    lab["inventory"].assert_not_called()

    lab["executor"].assert_not_called()


# ==========================================
# 8. Destination and Configuration Integrity
# 4 tests
# ==========================================

def test_destination_prepared_once(lab):

    report = scan_tls_pqc(
        "https://www.example.com",
        budget=lab["new_budget"](),
    )

    lab["prepare"].assert_called_once()

    assert report.hostname == "www.example.com"

    assert report.ip_address == "8.8.8.8"

    for call in lab["executor"].call_args_list:

        assert call.args[0] is lab["destination"]


def test_pinned_scanner_does_not_resolve(lab):

    run_scan(lab)

    lab["prepare"].assert_not_called()


def test_configuration_forwarding(lab):

    budget = lab["new_budget"]()

    run_scan(
        lab,
        budget=budget,
        binary="/approved/openssl",
        ca_bundle="/approved/ca.pem",
    )

    lab["inventory"].assert_called_once_with(
        binary="/approved/openssl"
    )

    for call in lab["executor"].call_args_list:

        assert call.kwargs["budget"] is budget

        assert call.kwargs["binary"] == (
            "/approved/openssl"
        )

        assert call.kwargs["ca_bundle"] == (
            "/approved/ca.pem"
        )


def test_invalid_destination(lab):

    with pytest.raises(PQCScannerError):

        scan_pinned_pqc(
            None,
            budget=lab["new_budget"](),
        )

    lab["executor"].assert_not_called()


# ==========================================
# 9. Report Integrity
# 4 tests
# ==========================================

def test_complete_report(lab):

    report = run_scan(lab)

    assert report.coverage_status == "COMPLETE"

    assert report.coverage_percent == 100.0

    assert report.negotiated_hybrid_groups == (
        GROUP_NAMES[:3]
    )

    assert report.negotiated_standalone_groups == (
        GROUP_NAMES[3:]
    )


def test_partial_report(lab):

    report = run_scan(
        lab,
        budget=lab["new_budget"](
            max_probes=4
        ),
    )

    assert report.coverage_status == "PARTIAL"

    assert report.coverage_percent == 66.67

    assert report.not_tested_candidates == 2


def test_empty_inventory(lab):

    lab["inventory"].return_value = (
        make_inventory(())
    )

    report = run_scan(lab)

    assert report.coverage_status == "NOT_TESTED"

    assert report.coverage_percent == 0.0

    assert report.unavailable_groups == GROUP_NAMES

    assert len(report.findings) == 6

    lab["executor"].assert_not_called()


def test_serialization_and_privacy(lab):

    report = run_scan(lab).to_dict()

    serialized = json.dumps(
        report,
        allow_nan=False,
    )

    assert json.loads(serialized) == report

    assert report["summary"][
        "overall_pqc_readiness"
    ] == "NOT_ASSESSED"

    for marker in (
        "diagnostic_output",
        "CONNECTION ESTABLISHED",
        "CLIENT_RANDOM",
        "TRAFFIC_SECRET",
        "Master-Key",
        "BEGIN PRIVATE KEY",
        "session_ticket",
        "keylog",
        "stdout",
        "stderr",
    ):

        assert marker not in serialized
