import json
import os
import socket
import subprocess
import tempfile
import time

from pathlib import Path

from app.core.config import settings

from app.services.openssl_executor import (
    validate_openssl_binary,
    build_execution_environment,
)

from app.services.bounded_process import (
    run_bounded_process,
    ProcessExecutionError,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
    get_ca_bundle,
    validate_ca_bundle,
)

from app.services.tls_probe_parser import (
    parse_tls_probe,
)


HOST = "127.0.0.1"

TEST_HOSTNAME = "tls-lab.test"

SERVER_START_TIMEOUT = 5

CLIENT_TIMEOUT = 10


# ==========================================
# 1. Temporary Test Certificate
# ==========================================

def create_test_certificate(binary, directory):

    certificate = directory / "server-cert.pem"

    private_key = directory / "server-key.pem"

    result = run_bounded_process(
        (
            binary,
            "req",
            "-x509",
            "-newkey", "rsa:2048",
            "-sha256",
            "-noenc",
            "-days", "1",
            "-subj", f"/CN={TEST_HOSTNAME}",
            "-addext",
            f"subjectAltName=DNS:{TEST_HOSTNAME}",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout", str(private_key),
            "-out", str(certificate),
        ),
        timeout=15,
        max_output_bytes=65536,
    )

    if result.returncode != 0:

        raise RuntimeError(
            "Test certificate generation failed."
        )

    private_key.chmod(0o600)

    return certificate, private_key


# ==========================================
# 2. Local Server Port Selection
# ==========================================

def select_local_port():

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as sock:

        sock.bind((HOST, 0))

        return sock.getsockname()[1]


# ==========================================
# 3. Local Server Readiness
# ==========================================

def wait_for_server(process, port):

    deadline = (
        time.monotonic() + SERVER_START_TIMEOUT
    )

    while time.monotonic() < deadline:

        if process.poll() is not None:

            raise RuntimeError(
                "Local TLS server exited unexpectedly."
            )

        try:

            with socket.create_connection(
                (HOST, port),
                timeout=0.2,
            ):

                return

        except OSError:

            time.sleep(0.05)

    raise RuntimeError(
        "Local TLS server startup timed out."
    )


# ==========================================
# 4. Test-Only TLS Client
# ==========================================

def execute_local_probe(
    binary,
    port,
    protocol,
    certificate,
    *,
    group=None,
    verify_hostname=TEST_HOSTNAME,
):

    protocol_flag = (
        "-tls1_2"
        if protocol is TLSProtocol.TLS12
        else "-tls1_3"
    )

    command = (
        binary,
        "s_client",
        "-connect", f"{HOST}:{port}",
        "-servername", TEST_HOSTNAME,
        "-verify_hostname", verify_hostname,
        protocol_flag,
        "-brief",
        "-no-interactive",
        "-no_ign_eof",
        "-no_ticket",
        "-verify_return_error",
        "-CAfile", str(certificate),
        "-no-CApath",
        "-no-CAstore",
    )

    if group is not None:

        command += ("-groups", group)

    result = run_bounded_process(
        command,
        timeout=CLIENT_TIMEOUT,
        max_output_bytes=65536,
    )

    probe = TLSProbeResult(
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

    metadata = parse_tls_probe(probe)

    # Inspect only recognized diagnostic labels.
    # Never print the original diagnostic output.
    known_labels = (
        "Protocol version",
        "Ciphersuite",
        "Hash used",
        "Signature type",
        "Verification",
        "Verification error",
        "Server Temp Key",
        "Peer Temp Key",
        "Negotiated TLS1.3 group",
        "Negotiated TLS1.2 group",
        "Peer signature type",
        "Peer signing digest",
    )

    lines = result.stderr.decode(
        "utf-8",
        errors="replace",
    ).splitlines()

    observed_labels = [
        label
        for label in known_labels
        if any(
            line.strip().startswith(label + ":")
            for line in lines
        )
    ]

    return {
        "returncode": result.returncode,
        "observed_diagnostic_labels": observed_labels,
        "metadata": metadata.to_dict(),
    }


# ==========================================
# 5. Run Individual Integration Scenario
# ==========================================

def run_scenario(
    binary,
    certificate,
    private_key,
    name,
    protocol,
    *,
    server_protocol=None,
    group=None,
    verify_hostname=TEST_HOSTNAME,
    trust_bundle=None,
):

    port = select_local_port()

    server_protocol = (
        protocol
        if server_protocol is None
        else server_protocol
    )

    server_flag = (
        "-tls1_2"
        if server_protocol is TLSProtocol.TLS12
        else "-tls1_3"
    )

    server_command = (
        binary,
        "s_server",
        "-accept", f"{HOST}:{port}",
        "-cert", str(certificate),
        "-key", str(private_key),
        server_flag,
        "-quiet",
        "-no_ticket",
    )

    if group is not None:

        server_command += ("-groups", group)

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

        wait_for_server(process, port)

        result = execute_local_probe(
            binary,
            port,
            protocol,
            (
                certificate
                if trust_bundle is None
                else trust_bundle
            ),
            group=group,
            verify_hostname=verify_hostname,
        )

        return {
            "scenario": name,
            **result,
        }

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
# 6. Runtime Verification
# ==========================================

def main():

    binary = validate_openssl_binary(
        settings.openssl_binary
    )

    public_ca_bundle = validate_ca_bundle(
        get_ca_bundle()
    )

    scenarios = [
        {
            "name": "TLS12_CLASSICAL",
            "protocol": TLSProtocol.TLS12,
            "group": "X25519",
        },
        {
            "name": "TLS13_CLASSICAL",
            "protocol": TLSProtocol.TLS13,
            "group": "X25519",
        },
        {
            "name": "TLS13_HYBRID_PQC",
            "protocol": TLSProtocol.TLS13,
            "group": "X25519MLKEM768",
        },
        {
            "name": "HOSTNAME_MISMATCH",
            "protocol": TLSProtocol.TLS13,
            "verify_hostname": "wrong.tls-lab.test",
        },
        {
            "name": "UNTRUSTED_CERTIFICATE",
            "protocol": TLSProtocol.TLS13,
            "trust_bundle": public_ca_bundle,
        },
        {
            "name": "PROTOCOL_VERSION_MISMATCH",
            "protocol": TLSProtocol.TLS13,
            "server_protocol": TLSProtocol.TLS12,
        },
    ]

    results = []

    with tempfile.TemporaryDirectory(
        prefix="tls-reality-lab-"
    ) as temporary_directory:

        directory = Path(temporary_directory)

        certificate, private_key = (
            create_test_certificate(
                binary,
                directory,
            )
        )

        for scenario in scenarios:

            try:

                result = run_scenario(
                    binary,
                    certificate,
                    private_key,
                    **scenario,
                )

            except (
                RuntimeError,
                OSError,
                ProcessExecutionError,
            ) as error:

                result = {
                    "scenario": scenario["name"],
                    "outcome": "HARNESS_ERROR",
                    "error_type": type(error).__name__,
                }

            results.append(result)

    print("===== REAL LOCAL TLS INTELLIGENCE =====")

    print(json.dumps(
        {
            "source": "REAL_LOCAL_TLS",
            "network_scope": "LOOPBACK_ONLY",
            "scenarios": results,
        },
        indent=4,
    ))

    print("TEMPORARY TEST DIRECTORY CLEANED")
    print("NO EXTERNAL TLS CONNECTIONS REQUESTED")


if __name__ == "__main__":

    main()
