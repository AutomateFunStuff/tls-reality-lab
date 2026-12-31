from types import SimpleNamespace
from unittest.mock import Mock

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
    PROBE_MAX_OUTPUT_BYTES,
)

from app.services.tls_pqc_policy import (
    APPROVED_PQC_GROUPS,
    PQCPolicyError,
)

from app.services.tls_pqc_executor import (
    PQCExecutionError,
    build_pqc_probe_command,
    execute_pqc_probe,
)

from app.services.bounded_process import (
    ProcessExecutionError,
    ProcessTimeoutError,
    ProcessOutputLimitError,
)

import app.services.tls_pqc_executor as executor


TLS13 = TLSProtocol.TLS13

GROUP_NAMES = tuple(
    group.name
    for group in APPROVED_PQC_GROUPS
)

DEFAULT_GROUP = "X25519MLKEM768"


@pytest.fixture
def destination():

    return PinnedDestination(
        hostname="www.example.com",
        ip_address="8.8.8.8",
        port=443,
    )


@pytest.fixture
def base_command(monkeypatch):

    command = (
        "/approved/openssl",
        "s_client",
        "-connect",
        "8.8.8.8:443",
        "-servername",
        "www.example.com",
        "-verify_hostname",
        "www.example.com",
        "-tls1_3",
        "-brief",
        "-no-interactive",
        "-no_ign_eof",
        "-no_ticket",
        "-verify_return_error",
        "-CAfile",
        "/approved/ca.pem",
        "-no-CApath",
        "-no-CAstore",
    )

    builder = Mock(return_value=command)

    monkeypatch.setattr(
        executor,
        "build_tls_probe_command",
        builder,
    )

    return builder


@pytest.fixture
def process_runner(monkeypatch):

    runner = Mock(
        return_value=SimpleNamespace(
            returncode=0,
            stdout=b"",
            stderr=b"approved test metadata",
            duration_seconds=0.02,
        )
    )

    monkeypatch.setattr(
        executor,
        "run_bounded_process",
        runner,
    )

    return runner


# ==========================================
# 1. Approved Command Construction
# 6 tests
# ==========================================

@pytest.mark.parametrize("name", GROUP_NAMES)
def test_approved_commands(
    destination,
    base_command,
    name,
):

    command = build_pqc_probe_command(
        destination,
        TLS13,
        name,
    )

    assert command[-2:] == (
        "-groups",
        name,
    )

    assert command.count("-groups") == 1

    assert command[:-2] == (
        base_command.return_value
    )


# ==========================================
# 2. Security Argument Preservation
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "flag,expected",
    [
        ("-connect", "8.8.8.8:443"),
        ("-servername", "www.example.com"),
        ("-verify_hostname", "www.example.com"),
        ("-CAfile", "/approved/ca.pem"),
        ("-tls1_3", None),
        ("-verify_return_error", None),
    ],
)
def test_security_arguments(
    destination,
    base_command,
    flag,
    expected,
):

    command = build_pqc_probe_command(
        destination,
        TLS13,
        DEFAULT_GROUP,
    )

    assert flag in command

    if expected is not None:

        assert command[
            command.index(flag) + 1
        ] == expected


# ==========================================
# 3. Unapproved Group Rejection
# 8 tests
# ==========================================

@pytest.mark.parametrize(
    "name",
    [
        "ALL",
        "DEFAULT",
        "X25519",
        "X448MLKEM1024",
        "MLKEM768:X25519",
        "-connect",
        "MLKEM768\n",
        None,
    ],
)
def test_unapproved_groups(
    destination,
    base_command,
    process_runner,
    name,
):

    budget = ScanBudget()

    with pytest.raises(PQCPolicyError):

        execute_pqc_probe(
            destination,
            TLS13,
            name,
            budget=budget,
        )

    assert budget.snapshot().allocated_probes == 0

    base_command.assert_not_called()

    process_runner.assert_not_called()


# ==========================================
# 4. Protocol Restrictions
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "protocol",
    [
        TLSProtocol.TLS12,
        "TLSv1.3",
        None,
    ],
)
def test_invalid_protocol(
    destination,
    base_command,
    process_runner,
    protocol,
):

    budget = ScanBudget()

    with pytest.raises(PQCPolicyError):

        execute_pqc_probe(
            destination,
            protocol,
            DEFAULT_GROUP,
            budget=budget,
        )

    assert budget.snapshot().allocated_probes == 0

    process_runner.assert_not_called()


# ==========================================
# 5. Execution Result Handling
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "returncode,expected",
    [
        (0, TLSProbeStatus.COMPLETED),
        (1, TLSProbeStatus.NONZERO_EXIT),
        (2, TLSProbeStatus.NONZERO_EXIT),
        (-9, TLSProbeStatus.NONZERO_EXIT),
    ],
)
def test_execution_results(
    destination,
    base_command,
    process_runner,
    returncode,
    expected,
):

    process_runner.return_value.returncode = (
        returncode
    )

    budget = ScanBudget()

    result = execute_pqc_probe(
        destination,
        TLS13,
        DEFAULT_GROUP,
        budget=budget,
    )

    assert result.protocol is TLS13

    assert result.status is expected

    assert result.returncode == returncode

    assert result.duration_seconds == 0.02

    assert result.diagnostic_output == (
        b"approved test metadata"
    )

    assert budget.snapshot().allocated_probes == 1

    assert budget.snapshot().active is False


# ==========================================
# 6. Bounded Process Failures
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "error,expected",
    [
        (
            ProcessTimeoutError,
            TLSProbeStatus.TIMEOUT,
        ),
        (
            ProcessOutputLimitError,
            TLSProbeStatus.OUTPUT_LIMIT,
        ),
        (
            ProcessExecutionError,
            TLSProbeStatus.EXECUTION_FAILED,
        ),
    ],
)
def test_process_failures(
    destination,
    base_command,
    process_runner,
    error,
    expected,
):

    process_runner.side_effect = error(
        "internal test error"
    )

    budget = ScanBudget()

    result = execute_pqc_probe(
        destination,
        TLS13,
        DEFAULT_GROUP,
        budget=budget,
    )

    assert result.status is expected

    assert result.diagnostic_output == b""

    assert budget.snapshot().allocated_probes == 1

    assert budget.snapshot().active is False


# ==========================================
# 7. Shared Budget Enforcement
# 6 tests
# ==========================================

def test_probe_limit(
    destination,
    base_command,
    process_runner,
):

    budget = ScanBudget(
        ScanBudgetConfig(max_probes=1)
    )

    with budget.probe():
        pass

    with pytest.raises(
        ScanBudgetExhausted
    ) as error:

        execute_pqc_probe(
            destination,
            TLS13,
            DEFAULT_GROUP,
            budget=budget,
        )

    assert error.value.reason is (
        BudgetReason.PROBE_LIMIT_REACHED
    )

    process_runner.assert_not_called()


def test_active_probe(
    destination,
    base_command,
    process_runner,
):

    budget = ScanBudget()

    with budget.probe():

        with pytest.raises(
            ScanBudgetExhausted
        ) as error:

            execute_pqc_probe(
                destination,
                TLS13,
                DEFAULT_GROUP,
                budget=budget,
            )

        assert error.value.reason is (
            BudgetReason.PROBE_ACTIVE
        )

    process_runner.assert_not_called()


def test_deadline(
    destination,
    base_command,
    process_runner,
):

    now = [100.0]

    budget = ScanBudget(
        ScanBudgetConfig(scan_timeout=1.0),
        clock=lambda: now[0],
    )

    now[0] = 102.0

    with pytest.raises(
        ScanBudgetExhausted
    ) as error:

        execute_pqc_probe(
            destination,
            TLS13,
            DEFAULT_GROUP,
            budget=budget,
        )

    assert error.value.reason is (
        BudgetReason.DEADLINE_EXCEEDED
    )

    process_runner.assert_not_called()


def test_rate_interval(
    destination,
    base_command,
    process_runner,
):

    budget = ScanBudget(
        clock=lambda: 100.0,
    )

    with budget.probe():
        pass

    with pytest.raises(
        ScanBudgetExhausted
    ) as error:

        execute_pqc_probe(
            destination,
            TLS13,
            DEFAULT_GROUP,
            budget=budget,
        )

    assert error.value.reason is (
        BudgetReason.RATE_INTERVAL_REQUIRED
    )

    process_runner.assert_not_called()


def test_probe_timeout_limit(
    destination,
    base_command,
    process_runner,
):

    budget = ScanBudget(
        ScanBudgetConfig(probe_timeout=2.0),
        clock=lambda: 100.0,
    )

    execute_pqc_probe(
        destination,
        TLS13,
        DEFAULT_GROUP,
        budget=budget,
    )

    assert process_runner.call_args.kwargs[
        "timeout"
    ] == 2.0


def test_remaining_scan_deadline(
    destination,
    base_command,
    process_runner,
):

    now = [100.0]

    budget = ScanBudget(
        ScanBudgetConfig(
            scan_timeout=5.0,
            probe_timeout=10.0,
        ),
        clock=lambda: now[0],
    )

    now[0] = 104.0

    execute_pqc_probe(
        destination,
        TLS13,
        DEFAULT_GROUP,
        budget=budget,
    )

    assert process_runner.call_args.kwargs[
        "timeout"
    ] == 1.0


# ==========================================
# 8. Configuration and Privacy
# 4 tests
# ==========================================

def test_invalid_budget(
    destination,
    base_command,
    process_runner,
):

    with pytest.raises(PQCExecutionError):

        execute_pqc_probe(
            destination,
            TLS13,
            DEFAULT_GROUP,
            budget=None,
        )

    base_command.assert_not_called()

    process_runner.assert_not_called()


def test_configuration_forwarding(
    destination,
    base_command,
):

    build_pqc_probe_command(
        destination,
        TLS13,
        DEFAULT_GROUP,
        binary="/custom/openssl",
        ca_bundle="/custom/ca.pem",
    )

    base_command.assert_called_once_with(
        destination,
        TLS13,
        binary="/custom/openssl",
        ca_bundle="/custom/ca.pem",
    )


def test_output_limit(
    destination,
    base_command,
    process_runner,
):

    execute_pqc_probe(
        destination,
        TLS13,
        DEFAULT_GROUP,
        budget=ScanBudget(),
    )

    assert process_runner.call_args.kwargs[
        "max_output_bytes"
    ] == PROBE_MAX_OUTPUT_BYTES

    assert PROBE_MAX_OUTPUT_BYTES == 65536


def test_stdout_not_retained(
    destination,
    base_command,
    process_runner,
):

    process_runner.return_value.stdout = (
        b"UNEXPECTED_STDOUT_MARKER"
    )

    result = execute_pqc_probe(
        destination,
        TLS13,
        DEFAULT_GROUP,
        budget=ScanBudget(),
    )

    assert b"UNEXPECTED_STDOUT_MARKER" not in (
        result.diagnostic_output
    )

    assert "UNEXPECTED_STDOUT_MARKER" not in (
        repr(result)
    )

    assert "approved test metadata" not in (
        repr(result)
    )
