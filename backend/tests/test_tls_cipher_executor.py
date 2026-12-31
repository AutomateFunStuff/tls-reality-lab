import sys
import time

from unittest.mock import patch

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

from app.services.tls_cipher_policy import (
    APPROVED_CIPHERS,
    CipherPolicyError,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
)

from app.services.bounded_process import (
    BoundedProcessResult,
    ProcessExecutionError,
    ProcessTimeoutError,
    ProcessOutputLimitError,
)

from app.services.tls_cipher_executor import (
    CipherExecutionError,
    build_cipher_probe_command,
    execute_cipher_probe,
)


MODULE = "app.services.tls_cipher_executor"

TLS13_CIPHER = "TLS_AES_256_GCM_SHA384"

TLS12_CIPHER = (
    "ECDHE-RSA-AES256-GCM-SHA384"
)


@pytest.fixture
def destination():

    # Synthetic destination for command tests.
    # No network connection is permitted.

    return PinnedDestination(
        hostname="www.example.com",
        ip_address="8.8.8.8",
        port=443,
    )


@pytest.fixture
def ca_bundle(tmp_path):

    path = tmp_path / "test-ca.pem"

    path.write_text("TEST CA PLACEHOLDER")

    return str(path)


@pytest.fixture
def budget():

    return ScanBudget()


@pytest.fixture
def process_result():

    return BoundedProcessResult(
        returncode=0,
        stdout=b"DISCARDED_STDOUT",
        stderr=b"TEST_DIAGNOSTIC_METADATA",
        duration_seconds=0.02,
    )


def execute(
    destination,
    ca_bundle,
    budget,
    *,
    protocol=TLSProtocol.TLS13,
    cipher_name=TLS13_CIPHER,
):

    return execute_cipher_probe(
        destination,
        protocol,
        cipher_name,
        budget=budget,
        binary=sys.executable,
        ca_bundle=ca_bundle,
    )


# ==========================================
# 1. Approved Cipher Commands
# 12 tests
# ==========================================

@pytest.mark.parametrize(
    "cipher",
    APPROVED_CIPHERS,
)
def test_approved_cipher_command(
    destination,
    ca_bundle,
    cipher,
):

    command = build_cipher_probe_command(
        destination,
        cipher.protocol,
        cipher.name,
        binary=sys.executable,
        ca_bundle=ca_bundle,
    )

    expected_option = (
        "-ciphersuites"
        if cipher.protocol is TLSProtocol.TLS13
        else "-cipher"
    )

    assert command[-2:] == (
        expected_option,
        cipher.name,
    )

    assert command.count(expected_option) == 1


# ==========================================
# 2. Existing Security Controls Preserved
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "option, expected",
    [
        ("-connect", "8.8.8.8:443"),
        ("-servername", "www.example.com"),
        ("-verify_hostname", "www.example.com"),
        ("-verify_return_error", None),
        ("-no-CApath", None),
        ("-no-CAstore", None),
    ],
)
def test_security_controls_preserved(
    destination,
    ca_bundle,
    option,
    expected,
):

    command = build_cipher_probe_command(
        destination,
        TLSProtocol.TLS13,
        TLS13_CIPHER,
        binary=sys.executable,
        ca_bundle=ca_bundle,
    )

    assert option in command

    if expected is not None:

        index = command.index(option)

        assert command[index + 1] == expected


# ==========================================
# 3. Unsafe Cipher Rejection
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "cipher_name",
    [
        "ALL",
        "DEFAULT",
        "@SECLEVEL=0",
        "ALL:!aNULL",
        "-connect",
        TLS12_CIPHER,
    ],
)
def test_unsafe_cipher_never_executes(
    destination,
    ca_bundle,
    budget,
    cipher_name,
):

    with patch(
        f"{MODULE}.run_bounded_process"
    ) as runner:

        with pytest.raises(CipherPolicyError):

            execute(
                destination,
                ca_bundle,
                budget,
                cipher_name=cipher_name,
            )

        runner.assert_not_called()

    assert budget.snapshot().allocated_probes == 0


# ==========================================
# 4. Successful Execution
# 4 tests
# ==========================================

def test_successful_execution(
    destination,
    ca_bundle,
    budget,
    process_result,
):

    with patch(
        f"{MODULE}.run_bounded_process",
        return_value=process_result,
    ) as runner:

        result = execute(
            destination,
            ca_bundle,
            budget,
        )

    assert result.status is (
        TLSProbeStatus.COMPLETED
    )

    assert result.returncode == 0

    runner.assert_called_once()


def test_successful_allocation_consumed(
    destination,
    ca_bundle,
    budget,
    process_result,
):

    with patch(
        f"{MODULE}.run_bounded_process",
        return_value=process_result,
    ):

        execute(
            destination,
            ca_bundle,
            budget,
        )

    snapshot = budget.snapshot()

    assert snapshot.allocated_probes == 1

    assert not snapshot.active


def test_output_limit_forwarded(
    destination,
    ca_bundle,
    budget,
    process_result,
):

    with patch(
        f"{MODULE}.run_bounded_process",
        return_value=process_result,
    ) as runner:

        execute(
            destination,
            ca_bundle,
            budget,
        )

    assert runner.call_args.kwargs[
        "max_output_bytes"
    ] == 65536


def test_diagnostic_stdout_discarded(
    destination,
    ca_bundle,
    budget,
    process_result,
):

    with patch(
        f"{MODULE}.run_bounded_process",
        return_value=process_result,
    ):

        result = execute(
            destination,
            ca_bundle,
            budget,
        )

    assert result.diagnostic_output == (
        b"TEST_DIAGNOSTIC_METADATA"
    )

    assert b"DISCARDED_STDOUT" not in (
        result.diagnostic_output
    )

    assert "TEST_DIAGNOSTIC_METADATA" not in (
        repr(result)
    )


# ==========================================
# 5. Execution Failure Handling
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "error, expected_status",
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
def test_execution_failure(
    destination,
    ca_bundle,
    budget,
    error,
    expected_status,
):

    with patch(
        f"{MODULE}.run_bounded_process",
        side_effect=error("Simulated failure"),
    ):

        result = execute(
            destination,
            ca_bundle,
            budget,
        )

    assert result.status is expected_status

    assert result.diagnostic_output == b""

    assert budget.snapshot().allocated_probes == 1

    assert not budget.snapshot().active


def test_nonzero_exit(
    destination,
    ca_bundle,
    budget,
):

    process_result = BoundedProcessResult(
        returncode=1,
        stdout=b"",
        stderr=b"Handshake failed",
        duration_seconds=0.02,
    )

    with patch(
        f"{MODULE}.run_bounded_process",
        return_value=process_result,
    ):

        result = execute(
            destination,
            ca_bundle,
            budget,
        )

    assert result.status is (
        TLSProbeStatus.NONZERO_EXIT
    )

    assert result.returncode == 1


# ==========================================
# 6. Budget Enforcement
# 6 tests
# ==========================================

def test_probe_limit_blocks_execution(
    destination,
    ca_bundle,
):

    budget = ScanBudget(
        ScanBudgetConfig(max_probes=1)
    )

    with budget.probe():

        pass

    with patch(
        f"{MODULE}.run_bounded_process"
    ) as runner:

        with pytest.raises(
            ScanBudgetExhausted
        ) as error:

            execute(
                destination,
                ca_bundle,
                budget,
            )

        runner.assert_not_called()

    assert error.value.reason is (
        BudgetReason.PROBE_LIMIT_REACHED
    )


def test_deadline_blocks_execution(
    destination,
    ca_bundle,
):

    now = time.monotonic()

    clock = [now]

    budget = ScanBudget(
        ScanBudgetConfig(scan_timeout=1),
        clock=lambda: clock[0],
    )

    clock[0] += 2

    with patch(
        f"{MODULE}.run_bounded_process"
    ) as runner:

        with pytest.raises(
            ScanBudgetExhausted
        ) as error:

            execute(
                destination,
                ca_bundle,
                budget,
            )

        runner.assert_not_called()

    assert error.value.reason is (
        BudgetReason.DEADLINE_EXCEEDED
    )


def test_active_probe_blocks_execution(
    destination,
    ca_bundle,
    budget,
):

    with budget.probe():

        with patch(
            f"{MODULE}.run_bounded_process"
        ) as runner:

            with pytest.raises(
                ScanBudgetExhausted
            ) as error:

                execute(
                    destination,
                    ca_bundle,
                    budget,
                )

            runner.assert_not_called()

    assert error.value.reason is (
        BudgetReason.PROBE_ACTIVE
    )


def test_rate_interval_blocks_execution(
    destination,
    ca_bundle,
):

    now = time.monotonic()

    budget = ScanBudget(
        clock=lambda: now
    )

    with budget.probe():

        pass

    with patch(
        f"{MODULE}.run_bounded_process"
    ) as runner:

        with pytest.raises(
            ScanBudgetExhausted
        ) as error:

            execute(
                destination,
                ca_bundle,
                budget,
            )

        runner.assert_not_called()

    assert error.value.reason is (
        BudgetReason.RATE_INTERVAL_REQUIRED
    )


def test_remaining_timeout_forwarded(
    destination,
    ca_bundle,
    process_result,
):

    now = time.monotonic()

    clock = [now]

    budget = ScanBudget(
        ScanBudgetConfig(scan_timeout=5),
        clock=lambda: clock[0],
    )

    clock[0] += 3

    with patch(
        f"{MODULE}.time.monotonic",
        return_value=clock[0],
    ):

        with patch(
            f"{MODULE}.run_bounded_process",
            return_value=process_result,
        ) as runner:

            execute(
                destination,
                ca_bundle,
                budget,
            )

    assert runner.call_args.kwargs[
        "timeout"
    ] == 2


def test_expired_allocation_never_executes(
    destination,
    ca_bundle,
):

    now = time.monotonic()

    budget = ScanBudget(
        ScanBudgetConfig(probe_timeout=1),
        clock=lambda: now,
    )

    with patch(
        f"{MODULE}.time.monotonic",
        return_value=now + 2,
    ):

        with patch(
            f"{MODULE}.run_bounded_process"
        ) as runner:

            with pytest.raises(
                ScanBudgetExhausted
            ) as error:

                execute(
                    destination,
                    ca_bundle,
                    budget,
                )

            runner.assert_not_called()

    assert error.value.reason is (
        BudgetReason.DEADLINE_EXCEEDED
    )

    assert not budget.snapshot().active

    assert budget.snapshot().allocated_probes == 1


# ==========================================
# 7. Configuration Validation
# 2 tests
# ==========================================

def test_invalid_budget(
    destination,
    ca_bundle,
):

    with patch(
        f"{MODULE}.run_bounded_process"
    ) as runner:

        with pytest.raises(
            CipherExecutionError
        ):

            execute(
                destination,
                ca_bundle,
                None,
            )

        runner.assert_not_called()


def test_invalid_destination(
    ca_bundle,
    budget,
):

    with patch(
        f"{MODULE}.run_bounded_process"
    ) as runner:

        with pytest.raises(ValueError):

            execute(
                None,
                ca_bundle,
                budget,
            )

        runner.assert_not_called()

    assert budget.snapshot().allocated_probes == 0
