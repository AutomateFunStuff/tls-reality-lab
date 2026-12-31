from app.security.destination_pinning import (
    PinnedDestination,
)

from app.services.scan_budget import (
    ScanBudget,
    ScanBudgetExhausted,
    BudgetReason,
)

from app.services.tls_group_policy import (
    build_group_arguments,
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


class GroupExecutionError(ValueError):
    pass


# ==========================================
# 1. Restricted Group Command Construction
# ==========================================

def build_group_probe_command(
    destination: PinnedDestination,
    protocol: TLSProtocol,
    group_name: str,
    *,
    binary: str | None = None,
    ca_bundle: str | None = None,
) -> tuple[str, ...]:

    group_arguments = build_group_arguments(
        group_name,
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
        *group_arguments,
    )


# ==========================================
# 2. Budget-Controlled Group Execution
# ==========================================

def execute_group_probe(
    destination: PinnedDestination,
    protocol: TLSProtocol,
    group_name: str,
    *,
    budget: ScanBudget,
    binary: str | None = None,
    ca_bundle: str | None = None,
) -> TLSProbeResult:

    if not isinstance(budget, ScanBudget):

        raise GroupExecutionError(
            "A valid scan budget is required."
        )

    # Validate configuration before consuming
    # a probe allocation.

    command = build_group_probe_command(
        destination,
        protocol,
        group_name,
        binary=binary,
        ca_bundle=ca_bundle,
    )

    with budget.probe() as allocation:

        snapshot = budget.snapshot()

        timeout = min(
            allocation.timeout_seconds,
            snapshot.remaining_seconds,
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

        return TLSProbeResult(
            protocol=protocol,
            status=(
                TLSProbeStatus.COMPLETED
                if result.returncode == 0
                else TLSProbeStatus.NONZERO_EXIT
            ),
            returncode=result.returncode,
            duration_seconds=result.duration_seconds,
            diagnostic_output=result.stderr,
        )
