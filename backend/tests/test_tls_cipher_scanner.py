import json

from unittest.mock import patch

import pytest

from app.security.destination_pinning import (
    PinnedDestination,
)

from app.services.openssl_ciphers import (
    OpenSSLCipherInventory,
    parse_openssl_ciphers,
)

from app.services.scan_budget import (
    ScanBudget,
    ScanBudgetConfig,
)

from app.services.tls_cipher_policy import (
    APPROVED_CIPHERS,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
)

from app.services.tls_cipher_intelligence import (
    CipherOutcome,
)

from app.services.tls_cipher_scanner import (
    CipherScannerError,
    scan_pinned_ciphers,
    scan_tls_ciphers,
    wait_for_probe_slot,
)


MODULE = "app.services.tls_cipher_scanner"


class FakeClock:

    def __init__(self):

        self.now = 100.0

    def __call__(self):

        return self.now

    def advance(self, seconds):

        self.now += seconds


@pytest.fixture
def clock():

    return FakeClock()


@pytest.fixture
def destination():

    return PinnedDestination(
        hostname="www.example.com",
        ip_address="8.8.8.8",
        port=443,
    )


@pytest.fixture
def inventory():

    lines = []

    for cipher in APPROVED_CIPHERS:

        if cipher.protocol is TLSProtocol.TLS13:

            line = (
                f"{cipher.name} TLSv1.3 "
                "Kx=any Au=any "
                "Enc=AESGCM(256) Mac=AEAD"
            )

        else:

            line = (
                f"{cipher.name} TLSv1.2 "
                "Kx=ECDH Au=RSA "
                "Enc=AESGCM(256) Mac=AEAD"
            )

        lines.append(line)

    return parse_openssl_ciphers(
        "\n".join(lines)
    )


def simulated_executor(
    destination,
    protocol,
    cipher_name,
    *,
    budget,
    **kwargs,
):

    with budget.probe():

        diagnostic = (
            "CONNECTION ESTABLISHED\n"
            f"Protocol version: {protocol.value}\n"
            f"Ciphersuite: {cipher_name}\n"
            "Verification: OK\n"
            "Unknown field: PRIVATE_MARKER\n"
        )

        return TLSProbeResult(
            protocol=protocol,
            status=TLSProbeStatus.COMPLETED,
            returncode=0,
            duration_seconds=0.02,
            diagnostic_output=diagnostic.encode(),
        )


def run_scan(
    destination,
    inventory,
    clock,
    *,
    max_probes=32,
    include_legacy=True,
    scan_timeout=60,
    executor=simulated_executor,
    budget=None,
):

    if budget is None:

        budget = ScanBudget(
            ScanBudgetConfig(
                max_probes=max_probes,
                scan_timeout=scan_timeout,
            ),
            clock=clock,
        )

    with (
        patch(
            f"{MODULE}.detect_openssl_ciphers",
            return_value=inventory,
        ),
        patch(
            f"{MODULE}.execute_cipher_probe",
            side_effect=executor,
        ) as runner,
        patch(
            f"{MODULE}.time.sleep",
            side_effect=clock.advance,
        ),
    ):

        report = scan_pinned_ciphers(
            destination,
            budget=budget,
            include_legacy=include_legacy,
        )

    return report, runner, budget


# ==========================================
# 1. Complete Negotiation Coverage
# 12 tests
# ==========================================

@pytest.mark.parametrize(
    "cipher",
    APPROVED_CIPHERS,
)
def test_approved_candidate(
    destination,
    inventory,
    clock,
    cipher,
):

    report, runner, budget = run_scan(
        destination,
        inventory,
        clock,
    )

    finding = next(
        finding
        for finding in report.findings
        if finding.requested_cipher == cipher.name
    )

    assert finding.negotiation_confirmed

    assert finding.negotiated_cipher == cipher.name

    assert runner.call_count == 12


# ==========================================
# 2. Report Summary
# 8 tests
# ==========================================

@pytest.mark.parametrize(
    "field, expected",
    [
        ("total_candidates", 12),
        ("tested_count", 12),
        ("negotiated_count", 12),
        ("not_tested_count", 0),
        ("unconfirmed_count", 0),
        ("coverage_status", "COMPLETE"),
        ("coverage_percent", 100.0),
        ("static_rsa_detected", True),
    ],
)
def test_report_summary(
    destination,
    inventory,
    clock,
    field,
    expected,
):

    report, _, _ = run_scan(
        destination,
        inventory,
        clock,
    )

    assert getattr(report, field) == expected


# ==========================================
# 3. Probe Budget Enforcement
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "limit",
    [1, 3, 5, 11],
)
def test_probe_limit(
    destination,
    inventory,
    clock,
    limit,
):

    report, runner, budget = run_scan(
        destination,
        inventory,
        clock,
        max_probes=limit,
    )

    assert runner.call_count == limit

    assert report.tested_count == limit

    assert report.not_tested_count == 12 - limit

    assert report.coverage_status == "PARTIAL"

    assert budget.snapshot().allocated_probes == limit

    assert all(
        finding.reason_code == "PROBE_LIMIT_REACHED"
        for finding in report.findings[limit:]
    )


# ==========================================
# 4. Local Capability and Policy
# 4 tests
# ==========================================

def test_empty_inventory(destination, clock):

    report, runner, _ = run_scan(
        destination,
        OpenSSLCipherInventory(ciphers=()),
        clock,
    )

    runner.assert_not_called()

    assert report.not_tested_count == 12

    assert report.coverage_status == "NOT_TESTED"


def test_partial_inventory(
    destination,
    inventory,
    clock,
):

    partial = OpenSSLCipherInventory(
        ciphers=inventory.ciphers[:1],
    )

    report, runner, _ = run_scan(
        destination,
        partial,
        clock,
    )

    assert runner.call_count == 1

    assert report.not_tested_count == 11

    assert report.findings[1].reason_code == (
        "NOT_LOCALLY_AVAILABLE"
    )


def test_legacy_excluded(
    destination,
    inventory,
    clock,
):

    report, runner, _ = run_scan(
        destination,
        inventory,
        clock,
        include_legacy=False,
    )

    assert runner.call_count == 11

    assert not report.static_rsa_detected

    assert report.findings[-1].reason_code == (
        "POLICY_EXCLUDED"
    )


def test_registry_order(
    destination,
    inventory,
    clock,
):

    report, _, _ = run_scan(
        destination,
        inventory,
        clock,
    )

    assert tuple(
        finding.requested_cipher
        for finding in report.findings
    ) == tuple(
        cipher.name
        for cipher in APPROVED_CIPHERS
    )


# ==========================================
# 5. Failure Handling
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "status, expected",
    [
        (
            TLSProbeStatus.TIMEOUT,
            CipherOutcome.TIMEOUT,
        ),
        (
            TLSProbeStatus.OUTPUT_LIMIT,
            CipherOutcome.OUTPUT_LIMIT,
        ),
        (
            TLSProbeStatus.EXECUTION_FAILED,
            CipherOutcome.EXECUTION_FAILED,
        ),
    ],
)
def test_failure_classification(
    destination,
    inventory,
    clock,
    status,
    expected,
):

    def failing_executor(
        destination,
        protocol,
        cipher_name,
        *,
        budget,
        **kwargs,
    ):

        with budget.probe():

            return TLSProbeResult(
                protocol=protocol,
                status=status,
            )

    report, runner, _ = run_scan(
        destination,
        inventory,
        clock,
        executor=failing_executor,
    )

    assert runner.call_count == 12

    assert report.negotiated_count == 0

    assert report.unconfirmed_count == 12

    assert report.coverage_status == "COMPLETE"

    assert not report.static_rsa_detected

    assert all(
        finding.outcome is expected
        for finding in report.findings
    )


# ==========================================
# 6. Deadline and Rate Enforcement
# 3 tests
# ==========================================

def test_expired_budget(
    destination,
    inventory,
    clock,
):

    budget = ScanBudget(clock=clock)

    clock.advance(61)

    report, runner, _ = run_scan(
        destination,
        inventory,
        clock,
        budget=budget,
    )

    runner.assert_not_called()

    assert report.not_tested_count == 12

    assert all(
        finding.reason_code == "DEADLINE_EXCEEDED"
        for finding in report.findings
    )


def test_rate_interval(
    destination,
    inventory,
    clock,
):

    report, runner, _ = run_scan(
        destination,
        inventory,
        clock,
    )

    assert runner.call_count == 12

    assert clock.now >= 102.75


def test_interval_exceeds_deadline(clock):

    budget = ScanBudget(
        ScanBudgetConfig(
            scan_timeout=0.1,
        ),
        clock=clock,
    )

    with budget.probe():

        pass

    reason = wait_for_probe_slot(budget)

    assert reason.value == "DEADLINE_EXCEEDED"


# ==========================================
# 7. Orchestration and Validation
# 4 tests
# ==========================================

def test_destination_resolved_once(
    destination,
    inventory,
    clock,
):

    budget = ScanBudget(clock=clock)

    with (
        patch(
            f"{MODULE}.prepare_destination",
            return_value=destination,
        ) as resolver,
        patch(
            f"{MODULE}.detect_openssl_ciphers",
            return_value=inventory,
        ),
        patch(
            f"{MODULE}.execute_cipher_probe",
            side_effect=simulated_executor,
        ) as runner,
        patch(
            f"{MODULE}.time.sleep",
            side_effect=clock.advance,
        ),
    ):

        report = scan_tls_ciphers(
            "https://www.example.com",
            budget=budget,
        )

    resolver.assert_called_once()

    assert report.tested_count == 12

    assert all(
        call.args[0] is destination
        for call in runner.call_args_list
    )


def test_invalid_budget(destination):

    with pytest.raises(CipherScannerError):

        scan_pinned_ciphers(
            destination,
            budget=None,
        )


def test_invalid_destination():

    with pytest.raises(CipherScannerError):

        scan_pinned_ciphers(
            None,
            budget=ScanBudget(),
        )


def test_invalid_legacy_policy(destination):

    with pytest.raises(CipherScannerError):

        scan_pinned_ciphers(
            destination,
            budget=ScanBudget(),
            include_legacy="yes",
        )


# ==========================================
# 8. Serialization and Privacy
# 2 tests
# ==========================================

def test_report_serialization(
    destination,
    inventory,
    clock,
):

    report, _, _ = run_scan(
        destination,
        inventory,
        clock,
    )

    data = report.to_dict()

    assert data["summary"]["negotiated_candidates"] == 12

    assert len(data["findings"]) == 12

    assert data["destination"]["port"] == 443

    json.dumps(data)


def test_raw_diagnostics_not_exposed(
    destination,
    inventory,
    clock,
):

    report, _, _ = run_scan(
        destination,
        inventory,
        clock,
    )

    serialized = json.dumps(report.to_dict())

    for marker in (
        "PRIVATE_MARKER",
        "diagnostic_output",
        "CONNECTION ESTABLISHED",
        "stdout",
        "stderr",
    ):

        assert marker not in serialized
