import sys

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

from app.services.tls_group_policy import (
    APPROVED_CLASSICAL_GROUPS,
    GroupPolicyError,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeError,
    PROBE_MAX_OUTPUT_BYTES,
)

from app.services.bounded_process import (
    ProcessExecutionError,
    ProcessTimeoutError,
    ProcessOutputLimitError,
)

from app.services.tls_group_executor import (
    GroupExecutionError,
    build_group_probe_command,
    execute_group_probe,
)

import app.services.tls_group_executor as executor


TLS13 = TLSProtocol.TLS13

TLS12 = TLSProtocol.TLS12


# ==========================================
# 1. Test Fixtures
# ==========================================

@pytest.fixture
def destination():

    # Synthetic command-construction fixture.
    # This is not a verified DNS association.

    return PinnedDestination(
        "www.example.com",
        "8.8.8.8",
        443,
    )


@pytest.fixture
def runtime_options(tmp_path):

    ca_bundle = tmp_path / "test-ca.pem"

    ca_bundle.write_text(
        "TEST PLACEHOLDER"
    )

    return {
        "binary": sys.executable,
        "ca_bundle": str(ca_bundle),
    }


@pytest.fixture
def budget():

    return ScanBudget()


@pytest.fixture(autouse=True)
def prevent_real_process_execution(monkeypatch):

    def blocked(*args, **kwargs):

        pytest.fail(
            "Unexpected real process execution."
        )

    monkeypatch.setattr(
        executor,
        "run_bounded_process",
        blocked,
    )


def fake_result(
    returncode=0,
    stderr=b"TEST DIAGNOSTICS",
):

    return SimpleNamespace(
        returncode=returncode,
        stdout=b"NOT EXPORTED",
        stderr=stderr,
        duration_seconds=0.02,
    )


# ==========================================
# 2. Approved Group Commands
# 7 tests
# ==========================================

@pytest.mark.parametrize(
    "group",
    APPROVED_CLASSICAL_GROUPS,
)
def test_approved_group_command(
    destination,
    runtime_options,
    group,
):

    command = build_group_probe_command(
        destination,
        TLS13,
        group.name,
        **runtime_options,
    )

    assert command[-2:] == (
        "-groups",
        group.name,
    )

    assert command.count("-groups") == 1

    assert "-tls1_3" in command

    assert "-tls1_2" not in command


# ==========================================
# 3. Security Command Restrictions
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "flag, expected",
    [
        ("-connect", "8.8.8.8:443"),
        ("-servername", "www.example.com"),
        ("-verify_hostname", "www.example.com"),
        ("-verify_return_error", None),
        ("-no-CApath", None),
        ("-no-CAstore", None),
    ],
)
def test_group_security_arguments(
    destination,
    runtime_options,
    flag,
    expected,
):

    command = build_group_probe_command(
        destination,
        TLS13,
        "X25519",
        **runtime_options,
    )

    assert flag in command

    if expected is not None:

        assert command[
            command.index(flag) + 1
        ] == expected

    forbidden = (
        "-keylogfile",
        "-sess_out",
        "-debug",
        "-msg",
        "-trace",
        "-prexit",
        "-cipher",
        "-ciphersuites",
    )

    for item in forbidden:

        assert item not in command


# ==========================================
# 4. Unapproved Group Rejection
# 8 tests
# ==========================================

@pytest.mark.parametrize(
    "group",
    [
        "",
        None,
        "ALL",
        "X25519:secp256r1",
        "X25519MLKEM768",
        "MLKEM768",
        "-connect",
        "X25519\x00",
    ],
)
def test_unapproved_group(
    destination,
    runtime_options,
    budget,
    group,
):

    with pytest.raises(GroupPolicyError):

        execute_group_probe(
            destination,
            TLS13,
            group,
            budget=budget,
            **runtime_options,
        )

    assert budget.snapshot().allocated_probes == 0


# ==========================================
# 5. Protocol Restrictions
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "protocol",
    [
        TLS12,
        "TLSv1.3",
        None,
    ],
)
def test_invalid_group_protocol(
    destination,
    runtime_options,
    budget,
    protocol,
):

    with pytest.raises(GroupPolicyError):

        execute_group_probe(
            destination,
            protocol,
            "X25519",
            budget=budget,
            **runtime_options,
        )

    assert budget.snapshot().allocated_probes == 0


# ==========================================
# 6. Successful Process Execution
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "group",
    [
        "X25519",
        "secp256r1",
        "X448",
        "ffdhe2048",
    ],
)
def test_group_execution(
    monkeypatch,
    destination,
    runtime_options,
    budget,
    group,
):

    calls = []

    def runner(
        command,
        *,
        timeout,
        max_output_bytes,
    ):

        calls.append(command)

        assert command[-2:] == (
            "-groups",
            group,
        )

        assert 0 < timeout <= 10

        assert max_output_bytes == (
            PROBE_MAX_OUTPUT_BYTES
        )

        return fake_result()

    monkeypatch.setattr(
        executor,
        "run_bounded_process",
        runner,
    )

    result = execute_group_probe(
        destination,
        TLS13,
        group,
        budget=budget,
        **runtime_options,
    )

    assert result.status is (
        TLSProbeStatus.COMPLETED
    )

    assert result.protocol is TLS13

    assert result.returncode == 0

    assert result.diagnostic_output == (
        b"TEST DIAGNOSTICS"
    )

    assert b"NOT EXPORTED" not in (
        result.diagnostic_output
    )

    assert len(calls) == 1

    snapshot = budget.snapshot()

    assert snapshot.allocated_probes == 1

    assert snapshot.active is False


# ==========================================
# 7. Process Failure Handling
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "exception, expected_status",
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
def test_group_process_failure(
    monkeypatch,
    destination,
    runtime_options,
    budget,
    exception,
    expected_status,
):

    def runner(*args, **kwargs):

        raise exception(
            "INTERNAL TEST FAILURE"
        )

    monkeypatch.setattr(
        executor,
        "run_bounded_process",
        runner,
    )

    result = execute_group_probe(
        destination,
        TLS13,
        "X25519",
        budget=budget,
        **runtime_options,
    )

    assert result.status is expected_status

    assert result.returncode is None

    assert result.diagnostic_output == b""

    assert budget.snapshot().allocated_probes == 1

    assert budget.snapshot().active is False


def test_group_nonzero_exit(
    monkeypatch,
    destination,
    runtime_options,
    budget,
):

    monkeypatch.setattr(
        executor,
        "run_bounded_process",
        lambda *args, **kwargs: fake_result(
            returncode=1
        ),
    )

    result = execute_group_probe(
        destination,
        TLS13,
        "X25519",
        budget=budget,
        **runtime_options,
    )

    assert result.status is (
        TLSProbeStatus.NONZERO_EXIT
    )

    assert result.returncode == 1

    assert budget.snapshot().active is False


# ==========================================
# 8. Shared Budget Enforcement
# 6 tests
# ==========================================

def test_invalid_budget(
    destination,
    runtime_options,
):

    with pytest.raises(GroupExecutionError):

        execute_group_probe(
            destination,
            TLS13,
            "X25519",
            budget=None,
            **runtime_options,
        )


def test_exhausted_budget(
    destination,
    runtime_options,
):

    budget = ScanBudget(
        ScanBudgetConfig(
            max_probes=1
        )
    )

    with budget.probe():

        pass

    with pytest.raises(
        ScanBudgetExhausted
    ) as error:

        execute_group_probe(
            destination,
            TLS13,
            "X25519",
            budget=budget,
            **runtime_options,
        )

    assert error.value.reason is (
        BudgetReason.PROBE_LIMIT_REACHED
    )


def test_active_budget(
    destination,
    runtime_options,
    budget,
):

    with budget.probe():

        with pytest.raises(
            ScanBudgetExhausted
        ) as error:

            execute_group_probe(
                destination,
                TLS13,
                "X25519",
                budget=budget,
                **runtime_options,
            )

        assert error.value.reason is (
            BudgetReason.PROBE_ACTIVE
        )


def test_budget_rate_interval(
    destination,
    runtime_options,
):

    budget = ScanBudget(
        clock=lambda: 100.0
    )

    with budget.probe():

        pass

    with pytest.raises(
        ScanBudgetExhausted
    ) as error:

        execute_group_probe(
            destination,
            TLS13,
            "X25519",
            budget=budget,
            **runtime_options,
        )

    assert error.value.reason is (
        BudgetReason.RATE_INTERVAL_REQUIRED
    )


def test_budget_deadline(
    destination,
    runtime_options,
):

    now = [100.0]

    budget = ScanBudget(
        ScanBudgetConfig(
            scan_timeout=1.0
        ),
        clock=lambda: now[0],
    )

    now[0] = 102.0

    with pytest.raises(
        ScanBudgetExhausted
    ) as error:

        execute_group_probe(
            destination,
            TLS13,
            "X25519",
            budget=budget,
            **runtime_options,
        )

    assert error.value.reason is (
        BudgetReason.DEADLINE_EXCEEDED
    )

    assert budget.snapshot().allocated_probes == 0


def test_remaining_budget_timeout(
    monkeypatch,
    destination,
    runtime_options,
):

    now = [100.0]

    budget = ScanBudget(
        ScanBudgetConfig(
            scan_timeout=5.0,
            probe_timeout=10.0,
        ),
        clock=lambda: now[0],
    )

    now[0] = 103.0

    def runner(
        command,
        *,
        timeout,
        max_output_bytes,
    ):

        assert timeout == pytest.approx(2.0)

        return fake_result()

    monkeypatch.setattr(
        executor,
        "run_bounded_process",
        runner,
    )

    result = execute_group_probe(
        destination,
        TLS13,
        "X25519",
        budget=budget,
        **runtime_options,
    )

    assert result.status is (
        TLSProbeStatus.COMPLETED
    )


# ==========================================
# 9. Configuration Failure
# 2 tests
# ==========================================

@pytest.mark.parametrize(
    "field",
    [
        "binary",
        "ca_bundle",
    ],
)
def test_invalid_runtime_configuration(
    destination,
    runtime_options,
    budget,
    tmp_path,
    field,
):

    runtime_options[field] = str(
        tmp_path / "nonexistent"
    )

    with pytest.raises(TLSProbeError):

        execute_group_probe(
            destination,
            TLS13,
            "X25519",
            budget=budget,
            **runtime_options,
        )

    assert budget.snapshot().allocated_probes == 0
