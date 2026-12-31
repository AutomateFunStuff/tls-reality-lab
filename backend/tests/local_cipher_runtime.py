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

from app.services.tls_cipher_policy import (
    build_cipher_arguments,
)

from app.services.tls_cipher_intelligence import (
    assess_cipher_probe,
)

from tests.local_tls_runtime import (
    create_test_certificate,
    select_local_port,
    wait_for_server,
)


HOST = "127.0.0.1"

TEST_HOSTNAME = "tls-lab.test"

TLS12 = TLSProtocol.TLS12

TLS13 = TLSProtocol.TLS13

CLIENT_TIMEOUT = 10

MAX_OUTPUT_BYTES = 65536


# ==========================================
# 1. Real Local Cipher Probe
# ==========================================

def execute_local_cipher_probe(
    binary,
    port,
    certificate,
    protocol,
    cipher_name,
    *,
    verify_hostname=TEST_HOSTNAME,
):

    cipher_arguments = build_cipher_arguments(
        cipher_name,
        protocol,
    )

    protocol_flag = (
        "-tls1_3"
        if protocol is TLS13
        else "-tls1_2"
    )

    command = (
        binary,
        "s_client",
        "-connect",
        f"{HOST}:{port}",
        "-servername",
        TEST_HOSTNAME,
        "-verify_hostname",
        verify_hostname,
        protocol_flag,
        "-brief",
        "-no-interactive",
        "-no_ign_eof",
        "-no_ticket",
        "-verify_return_error",
        "-CAfile",
        str(certificate),
        "-no-CApath",
        "-no-CAstore",
        *cipher_arguments,
    )

    try:

        result = run_bounded_process(
            command,
            timeout=CLIENT_TIMEOUT,
            max_output_bytes=MAX_OUTPUT_BYTES,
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


# ==========================================
# 2. Temporary Restricted TLS Server
# ==========================================

def run_cipher_scenario(
    binary,
    certificate,
    private_key,
    name,
    protocol,
    server_cipher,
    client_cipher,
    *,
    verify_hostname=TEST_HOSTNAME,
):

    server_arguments = build_cipher_arguments(
        server_cipher,
        protocol,
    )

    # Validate client policy before starting
    # the temporary server.

    build_cipher_arguments(
        client_cipher,
        protocol,
    )

    port = select_local_port()

    protocol_flag = (
        "-tls1_3"
        if protocol is TLS13
        else "-tls1_2"
    )

    command = (
        binary,
        "s_server",
        "-accept",
        f"{HOST}:{port}",
        "-cert",
        str(certificate),
        "-key",
        str(private_key),
        protocol_flag,
        "-quiet",
        "-no_ticket",
        *server_arguments,
    )

    process = subprocess.Popen(
        command,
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

        probe = execute_local_cipher_probe(
            binary,
            port,
            certificate,
            protocol,
            client_cipher,
            verify_hostname=verify_hostname,
        )

        finding = assess_cipher_probe(
            protocol,
            client_cipher,
            probe,
        )

        report = {
            "scenario": name,
            "server_cipher": server_cipher,
            "client_cipher": client_cipher,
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
# 3. Integration Scenario Registry
# ==========================================

MATCHING_SCENARIOS = (
    (
        "TLS13_AES256",
        TLS13,
        "TLS_AES_256_GCM_SHA384",
    ),
    (
        "TLS13_AES128",
        TLS13,
        "TLS_AES_128_GCM_SHA256",
    ),
    (
        "TLS13_CHACHA20",
        TLS13,
        "TLS_CHACHA20_POLY1305_SHA256",
    ),
    (
        "TLS12_ECDHE_AES256",
        TLS12,
        "ECDHE-RSA-AES256-GCM-SHA384",
    ),
    (
        "TLS12_ECDHE_AES128",
        TLS12,
        "ECDHE-RSA-AES128-GCM-SHA256",
    ),
    (
        "TLS12_ECDHE_CHACHA20",
        TLS12,
        "ECDHE-RSA-CHACHA20-POLY1305",
    ),
    (
        "TLS12_STATIC_RSA",
        TLS12,
        "AES256-GCM-SHA384",
    ),
)


def run_all_cipher_scenarios(
    binary,
    certificate,
    private_key,
):

    results = []

    for name, protocol, cipher in MATCHING_SCENARIOS:

        results.append(
            run_cipher_scenario(
                binary,
                certificate,
                private_key,
                name,
                protocol,
                cipher,
                cipher,
            )
        )

    results.append(
        run_cipher_scenario(
            binary,
            certificate,
            private_key,
            "TLS13_INCOMPATIBLE_CIPHER",
            TLS13,
            "TLS_AES_256_GCM_SHA384",
            "TLS_AES_128_GCM_SHA256",
        )
    )

    results.append(
        run_cipher_scenario(
            binary,
            certificate,
            private_key,
            "TLS12_INCOMPATIBLE_CIPHER",
            TLS12,
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES128-GCM-SHA256",
        )
    )

    results.append(
        run_cipher_scenario(
            binary,
            certificate,
            private_key,
            "TLS13_HOSTNAME_MISMATCH",
            TLS13,
            "TLS_AES_256_GCM_SHA384",
            "TLS_AES_256_GCM_SHA384",
            verify_hostname="wrong.tls-lab.test",
        )
    )

    return results


# ==========================================
# 4. Manual Integration Report
# ==========================================

def main():

    binary = validate_openssl_binary(
        settings.openssl_binary
    )

    with tempfile.TemporaryDirectory(
        prefix="tls-cipher-runtime-"
    ) as directory:

        certificate, private_key = (
            create_test_certificate(
                binary,
                Path(directory),
            )
        )

        results = run_all_cipher_scenarios(
            binary,
            certificate,
            private_key,
        )

    report = {
        "source": "REAL_LOCAL_TLS",
        "network_scope": "LOOPBACK_ONLY",
        "total_scenarios": len(results),
        "confirmed_negotiations": sum(
            item["finding"]["negotiation_confirmed"]
            for item in results
        ),
        "results": results,
    }

    print("===== REAL CIPHER INTELLIGENCE =====")

    print(json.dumps(report, indent=4))

    print(
        "TEMPORARY TEST DIRECTORY CLEANED"
    )

    print(
        "NO EXTERNAL TLS CONNECTIONS REQUESTED"
    )


if __name__ == "__main__":

    main()
