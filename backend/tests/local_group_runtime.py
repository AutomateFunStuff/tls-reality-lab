import json
import subprocess
import tempfile

from pathlib import Path

from app.core.config import settings

from app.services.openssl_executor import (
    validate_openssl_binary,
    build_execution_environment,
)

from app.services.bounded_process import (
    run_bounded_process,
    ProcessExecutionError,
    ProcessTimeoutError,
    ProcessOutputLimitError,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
)

from app.services.tls_group_policy import (
    APPROVED_CLASSICAL_GROUPS,
    build_group_arguments,
)

from app.services.tls_group_intelligence import (
    assess_group_probe,
)

from tests.local_tls_runtime import (
    create_test_certificate,
    select_local_port,
    wait_for_server,
)


HOST = "127.0.0.1"

TEST_HOSTNAME = "tls-lab.test"

TLS13 = TLSProtocol.TLS13

CLIENT_TIMEOUT = 10

MAX_OUTPUT_BYTES = 65536


# ==========================================
# 1. Local Group Probe
# ==========================================

def execute_local_group_probe(
    binary,
    port,
    certificate,
    group_name,
    *,
    verify_hostname=TEST_HOSTNAME,
):

    group_arguments = build_group_arguments(
        group_name,
        TLS13,
    )

    command = (
        str(binary),
        "s_client",
        "-connect",
        f"{HOST}:{port}",
        "-servername",
        TEST_HOSTNAME,
        "-verify_hostname",
        verify_hostname,
        "-tls1_3",
        "-brief",
        "-no-interactive",
        "-no_ign_eof",
        "-no_ticket",
        "-verify_return_error",
        "-CAfile",
        str(certificate),
        "-no-CApath",
        "-no-CAstore",
        *group_arguments,
    )

    try:

        result = run_bounded_process(
            command,
            timeout=CLIENT_TIMEOUT,
            max_output_bytes=MAX_OUTPUT_BYTES,
        )

    except ProcessTimeoutError:

        return TLSProbeResult(
            protocol=TLS13,
            status=TLSProbeStatus.TIMEOUT,
        )

    except ProcessOutputLimitError:

        return TLSProbeResult(
            protocol=TLS13,
            status=TLSProbeStatus.OUTPUT_LIMIT,
        )

    except ProcessExecutionError:

        return TLSProbeResult(
            protocol=TLS13,
            status=TLSProbeStatus.EXECUTION_FAILED,
        )

    return TLSProbeResult(
        protocol=TLS13,
        status=(
            TLSProbeStatus.COMPLETED
            if result.returncode == 0
            else TLSProbeStatus.NONZERO_EXIT
        ),
        returncode=result.returncode,
        duration_seconds=result.duration_seconds,
        diagnostic_output=result.stderr,
    )


# ==========================================
# 2. Real Client and Server Scenario
# ==========================================

def run_group_scenario(
    binary,
    certificate,
    private_key,
    name,
    server_group,
    client_group,
    *,
    verify_hostname=TEST_HOSTNAME,
):

    server_arguments = build_group_arguments(
        server_group,
        TLS13,
    )

    # Validate the client group before
    # starting any server process.

    build_group_arguments(
        client_group,
        TLS13,
    )

    port = select_local_port()

    server_command = (
        str(binary),
        "s_server",
        "-accept",
        f"{HOST}:{port}",
        "-cert",
        str(certificate),
        "-key",
        str(private_key),
        "-tls1_3",
        "-quiet",
        "-no_ticket",
        *server_arguments,
    )

    process = subprocess.Popen(
        server_command,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
        env=build_execution_environment(),
        close_fds=True,
    )

    try:

        wait_for_server(
            process,
            port,
        )

        probe = execute_local_group_probe(
            binary,
            port,
            certificate,
            client_group,
            verify_hostname=verify_hostname,
        )

        finding = assess_group_probe(
            client_group,
            probe,
        )

        report = {
            "scenario": name,
            "server_group": server_group,
            "client_group": client_group,
            "returncode": probe.returncode,
            "finding": finding.to_dict(),
        }

        del probe

        return report

    finally:

        try:

            if process.poll() is None:

                process.terminate()

                try:

                    process.wait(timeout=2)

                except subprocess.TimeoutExpired:

                    process.kill()

                    process.wait(timeout=2)

        finally:

            if process.stdin is not None:

                process.stdin.close()


# ==========================================
# 3. Matching Classical Group Registry
# ==========================================

MATCHING_SCENARIOS = tuple(
    (
        f"TLS13_{group.name.upper()}",
        group.name,
    )
    for group in APPROVED_CLASSICAL_GROUPS
)


# ==========================================
# 4. Execute All Real Group Scenarios
# ==========================================

def run_all_group_scenarios(
    binary,
    certificate,
    private_key,
):

    results = []

    for name, group in MATCHING_SCENARIOS:

        results.append(
            run_group_scenario(
                binary,
                certificate,
                private_key,
                name,
                group,
                group,
            )
        )

    results.append(
        run_group_scenario(
            binary,
            certificate,
            private_key,
            "ECDHE_GROUP_MISMATCH",
            "X25519",
            "secp256r1",
        )
    )

    results.append(
        run_group_scenario(
            binary,
            certificate,
            private_key,
            "FFDHE_ECDHE_MISMATCH",
            "ffdhe2048",
            "X25519",
        )
    )

    results.append(
        run_group_scenario(
            binary,
            certificate,
            private_key,
            "HOSTNAME_VERIFICATION_FAILURE",
            "X25519",
            "X25519",
            verify_hostname="wrong.tls-lab.test",
        )
    )

    return results


# ==========================================
# 5. Sanitized Runtime Report
# ==========================================

def main():

    binary = validate_openssl_binary(
        settings.openssl_binary
    )

    with tempfile.TemporaryDirectory(
        prefix="tls-classical-group-"
    ) as directory:

        temporary_path = Path(directory)

        certificate, private_key = (
            create_test_certificate(
                binary,
                temporary_path,
            )
        )

        results = run_all_group_scenarios(
            binary,
            certificate,
            private_key,
        )

    confirmed = sum(
        result["finding"][
            "negotiation_confirmed"
        ]
        for result in results
    )

    report = {
        "source": "REAL_LOCAL_TLS",
        "network_scope": "LOOPBACK_ONLY",
        "total_scenarios": len(results),
        "confirmed_negotiations": confirmed,
        "unconfirmed_negotiations": (
            len(results) - confirmed
        ),
        "temporary_directory_cleaned": (
            not temporary_path.exists()
        ),
        "results": results,
    }

    print(
        "===== REAL CLASSICAL GROUP INTELLIGENCE ====="
    )

    print(
        json.dumps(
            report,
            indent=4,
            allow_nan=False,
        )
    )

    print(
        "NO EXTERNAL TLS CONNECTIONS REQUESTED"
    )


if __name__ == "__main__":

    main()
