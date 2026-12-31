import time

from app.security.destination_pinning import (
    PinnedDestination,
)

from app.services.scan_budget import (
    ScanBudget,
    ScanBudgetExhausted,
    BudgetReason,
)

from app.services.tls_cipher_policy import (
    build_cipher_arguments,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
    PROBE_MAX_OUTPUT_BYTES,
    build_tls_probe_command,
)

from app.services.bounded_process import (
    run_bounded_process,
    ProcessExecutionError,
    ProcessTimeoutError,
    ProcessOutputLimitError,
)


class CipherExecutionError(ValueError):
    pass


# ==========================================
# 1. Restricted Cipher Command Builder
# ==========================================

def build_cipher_probe_command(
    destination: PinnedDestination,
    protocol: TLSProtocol,
    cipher_name: str,
    *,
    binary: str | None = None,
    ca_bundle: str | None = None,
) -> tuple[str, ...]:

    cipher_arguments = build_cipher_arguments(
        cipher_name,
        protocol,
    )

    base_command = build_tls_probe_command(
        destination,
        protocol,
        binary=binary,
        ca_bundle=ca_bundle,
    )

    return (
        *base_command,
        *cipher_arguments,
    )


# ==========================================
# 2. Budget-Controlled Cipher Execution
# ==========================================

def execute_cipher_probe(
    destination: PinnedDestination,
    protocol: TLSProtocol,
    cipher_name: str,
    *,
    budget: ScanBudget,
    binary: str | None = None,
    ca_bundle: str | None = None,
) -> TLSProbeResult:

    if not isinstance(budget, ScanBudget):

        raise CipherExecutionError(
            "Invalid scan budget."
        )

    # Validate configuration before consuming
    # a probe allocation.

    command = build_cipher_probe_command(
        destination,
        protocol,
        cipher_name,
        binary=binary,
        ca_bundle=ca_bundle,
    )

    with budget.probe() as allocation:

        # Recalculate the remaining permitted
        # execution time immediately before
        # starting the subprocess.

        timeout = min(
            allocation.timeout_seconds,
            allocation.deadline - time.monotonic(),
            budget.snapshot().remaining_seconds,
        )

        if timeout <= 0:

            raise ScanBudgetExhausted(
                BudgetReason.DEADLINE_EXCEEDED
            )

        try:

            result = run_bounded_process(
                command,
                timeout=timeout,
                max_output_bytes=(
                    PROBE_MAX_OUTPUT_BYTES
                ),
            )

        except ProcessTimeoutError:

            return TLSProbeResult(
                protocol=protocol,
                status=TLSProbeStatus.TIMEOUT,
            )

        except ProcessOutputLimitError:

            return TLSProbeResult(
                protocol=protocol,
                status=TLSProbeStatus.OUTPUT_LIMIT,
            )

        except ProcessExecutionError:

            return TLSProbeResult(
                protocol=protocol,
                status=TLSProbeStatus.EXECUTION_FAILED,
            )

        status = (
            TLSProbeStatus.COMPLETED
            if result.returncode == 0
            else TLSProbeStatus.NONZERO_EXIT
        )

        return TLSProbeResult(
            protocol=protocol,
            status=status,
            returncode=result.returncode,
            duration_seconds=result.duration_seconds,
            diagnostic_output=result.stderr,
        )
