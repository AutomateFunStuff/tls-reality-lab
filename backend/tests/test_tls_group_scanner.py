import json

from types import SimpleNamespace

import pytest

from app.security.destination_pinning import (
    PinnedDestination,
)

from app.services.scan_budget import (
    ScanBudget,
    ScanBudgetConfig,
    ScanBudgetExhausted,
    BudgetReason,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
)

from app.services.tls_group_policy import (
    APPROVED_CLASSICAL_GROUPS,
)

from app.services.tls_group_scanner import (
    GroupScannerError,
    scan_tls_groups,
    wait_for_group_probe,
)

import app.services.tls_group_scanner as scanner


GROUP_NAMES = tuple(
    group.name
    for group in APPROVED_CLASSICAL_GROUPS
)


# ==========================================
# 1. Mock Runtime
# ==========================================

@pytest.fixture
def runtime(monkeypatch):

    clock = [100.0]

    calls = {
        "resolution": [],
        "discovery": [],
        "probes": [],
        "sleep": [],
    }

    available = list(GROUP_NAMES)

    failures = {}

    def resolve(raw_url, **kwargs):

        calls["resolution"].append(
            (raw_url, kwargs)
        )

        return PinnedDestination(
            "www.example.com",
            "8.8.8.8",
            443,
        )

    def discover(**kwargs):

        calls["discovery"].append(kwargs)

        return SimpleNamespace(
            tls_groups=tuple(
                SimpleNamespace(name=name)
                for name in available
            )
        )

    def sleep(seconds):

        calls["sleep"].append(seconds)

        clock[0] += seconds + 0.000001

    def execute(
        destination,
        protocol,
        group_name,
        *,
        budget,
        **kwargs,
    ):

        with budget.probe():

            calls["probes"].append(
                (destination, protocol, group_name)
            )

            clock[0] += 0.02

            status = failures.get(
                group_name,
                TLSProbeStatus.COMPLETED,
            )

            if status is not TLSProbeStatus.COMPLETED:

                return TLSProbeResult(
                    protocol=protocol,
                    status=status,
                )

            diagnostics = (
                "CONNECTION ESTABLISHED\n"
                "Protocol version: TLSv1.3\n"
                "Ciphersuite: TLS_AES_256_GCM_SHA384\n"
                "Verification: OK\n"
                f"Negotiated TLS1.3 group: {group_name}"
            )

            return TLSProbeResult(
                protocol=protocol,
                status=TLSProbeStatus.COMPLETED,
                returncode=0,
                duration_seconds=0.02,
                diagnostic_output=diagnostics.encode(),
            )

    monkeypatch.setattr(
        scanner,
        "prepare_destination",
        resolve,
    )

    monkeypatch.setattr(
        scanner,
        "detect_openssl_groups",
        discover,
    )

    monkeypatch.setattr(
        scanner,
        "execute_group_probe",
        execute,
    )

    monkeypatch.setattr(
        scanner.time,
        "sleep",
        sleep,
    )

    def make_budget(max_probes=32, **kwargs):

        return ScanBudget(
            ScanBudgetConfig(
                max_probes=max_probes,
                **kwargs,
            ),
            clock=lambda: clock[0],
        )

    def run(budget=None, **kwargs):

        if budget is None:

            budget = make_budget()

        return scan_tls_groups(
            "https://www.example.com",
            budget=budget,
            **kwargs,
        )

    return SimpleNamespace(
        calls=calls,
        available=available,
        failures=failures,
        clock=clock,
        make_budget=make_budget,
        run=run,
    )


# ==========================================
# 2. Exact Group Coverage
# 7 tests
# ==========================================

@pytest.mark.parametrize(
    "name",
    GROUP_NAMES,
)
def test_negotiated_group(runtime, name):

    report = runtime.run()

    assert name in report.negotiated_groups

    assert report.coverage_status == "COMPLETE"

    assert report.tested_candidates == 7

    assert report.negotiated_candidates == 7

    assert report.coverage_percent == 100.0


# ==========================================
# 3. Shared Probe Limits
# 7 tests
# ==========================================

@pytest.mark.parametrize(
    "limit",
    range(1, 8),
)
def test_probe_limit(runtime, limit):

    budget = runtime.make_budget(
        max_probes=limit
    )

    report = runtime.run(budget)

    assert report.tested_candidates == limit

    assert report.negotiated_candidates == limit

    assert report.not_tested_candidates == (
        7 - limit
    )

    assert len(runtime.calls["probes"]) == limit

    assert budget.snapshot().allocated_probes == limit

    assert report.coverage_status == (
        "COMPLETE"
        if limit == 7
        else "PARTIAL"
    )

    for finding in report.findings[limit:]:

        assert finding.outcome.value == "NOT_TESTED"

        assert finding.reason_code == (
            "PROBE_LIMIT_REACHED"
        )


# ==========================================
# 4. Local Availability
# 7 tests
# ==========================================

@pytest.mark.parametrize(
    "name",
    GROUP_NAMES,
)
def test_unavailable_group(runtime, name):

    runtime.available.remove(name)

    report = runtime.run()

    assert report.unavailable_groups == (name,)

    assert report.tested_candidates == 6

    assert report.not_tested_candidates == 1

    assert report.negotiated_candidates == 6

    assert report.coverage_status == "PARTIAL"

    assert name not in report.negotiated_groups

    assert all(
        call[2] != name
        for call in runtime.calls["probes"]
    )


# ==========================================
# 5. Failure Classification
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "status",
    [
        TLSProbeStatus.TIMEOUT,
        TLSProbeStatus.OUTPUT_LIMIT,
        TLSProbeStatus.EXECUTION_FAILED,
    ],
)
def test_unconfirmed_group(runtime, status):

    runtime.failures["X25519"] = status

    report = runtime.run()

    assert report.coverage_status == "COMPLETE"

    assert report.tested_candidates == 7

    assert report.negotiated_candidates == 6

    assert report.unconfirmed_candidates == 1

    assert report.findings[0].outcome.value == (
        status.value
    )

    assert "X25519" not in report.negotiated_groups


# ==========================================
# 6. Budget Safety
# 5 tests
# ==========================================

def test_exhausted_budget(runtime):

    budget = runtime.make_budget(
        max_probes=1
    )

    with budget.probe():

        pass

    report = runtime.run(budget)

    assert report.tested_candidates == 0

    assert report.not_tested_candidates == 7

    assert report.coverage_status == "NOT_TESTED"

    assert runtime.calls["probes"] == []


def test_expired_budget(runtime):

    budget = runtime.make_budget(
        scan_timeout=1.0
    )

    runtime.clock[0] += 2.0

    report = runtime.run(budget)

    assert report.tested_candidates == 0

    assert all(
        finding.reason_code == "DEADLINE_EXCEEDED"
        for finding in report.findings
    )


def test_active_budget(runtime):

    budget = runtime.make_budget()

    with budget.probe():

        report = runtime.run(budget)

    assert report.tested_candidates == 0

    assert all(
        finding.reason_code == "PROBE_ACTIVE"
        for finding in report.findings
    )


def test_rate_interval(runtime):

    report = runtime.run()

    assert report.tested_candidates == 7

    assert len(runtime.calls["sleep"]) == 6

    assert all(
        0 < delay <= 0.25
        for delay in runtime.calls["sleep"]
    )


def test_rate_interval_exceeds_deadline(runtime):

    budget = runtime.make_budget(
        scan_timeout=0.1
    )

    with budget.probe():

        pass

    with pytest.raises(
        ScanBudgetExhausted
    ) as error:

        wait_for_group_probe(budget)

    assert error.value.reason is (
        BudgetReason.DEADLINE_EXCEEDED
    )

    assert runtime.calls["sleep"] == []


# ==========================================
# 7. Scanner Integrity
# 6 tests
# ==========================================

def test_single_destination_resolution(runtime):

    runtime.run()

    assert len(
        runtime.calls["resolution"]
    ) == 1


def test_single_capability_discovery(runtime):

    runtime.run()

    assert len(
        runtime.calls["discovery"]
    ) == 1


def test_pinned_destination_reuse(runtime):

    runtime.run()

    destinations = [
        call[0]
        for call in runtime.calls["probes"]
    ]

    assert all(
        destination is destinations[0]
        for destination in destinations
    )


def test_tls13_only(runtime):

    runtime.run()

    assert all(
        call[1] is TLSProtocol.TLS13
        for call in runtime.calls["probes"]
    )


def test_candidate_order(runtime):

    runtime.run()

    assert tuple(
        call[2]
        for call in runtime.calls["probes"]
    ) == GROUP_NAMES


def test_invalid_budget(runtime):

    with pytest.raises(GroupScannerError):

        runtime.run(budget="INVALID")

    assert runtime.calls["resolution"] == []


# ==========================================
# 8. Report Integrity
# 5 tests
# ==========================================

def test_group_families(runtime):

    report = runtime.run()

    assert len(
        report.negotiated_ecdhe_groups
    ) == 5

    assert len(
        report.negotiated_ffdhe_groups
    ) == 2


def test_no_available_groups(runtime):

    runtime.available.clear()

    report = runtime.run()

    assert report.coverage_status == "NOT_TESTED"

    assert report.coverage_percent == 0.0

    assert report.not_tested_candidates == 7

    assert len(report.unavailable_groups) == 7

    assert report.findings == ()

    assert runtime.calls["probes"] == []


def test_local_alias(runtime):

    runtime.available.remove("secp256r1")

    runtime.available.append("prime256v1")

    report = runtime.run()

    assert "secp256r1" in report.negotiated_groups

    assert report.unavailable_groups == ()


def test_report_serialization(runtime):

    report = runtime.run().to_dict()

    serialized = json.dumps(
        report,
        allow_nan=False,
    )

    assert json.loads(serialized) == report

    assert report["summary"]["pqc_readiness"] == (
        "NOT_ASSESSED"
    )

    assert report["summary"][
        "classical_negotiation_observed"
    ] is True


def test_report_privacy(runtime):

    report = runtime.run().to_dict()

    serialized = json.dumps(report)

    forbidden = (
        "diagnostic_output",
        "CONNECTION ESTABLISHED",
        "CLIENT_RANDOM",
        "TRAFFIC_SECRET",
        "Master-Key",
        "Resumption PSK",
        "BEGIN PRIVATE KEY",
        "BEGIN CERTIFICATE",
        "stdout",
        "stderr",
    )

    for marker in forbidden:

        assert marker not in serialized
