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
)

from app.services.tls_group_policy import (
    APPROVED_CLASSICAL_GROUPS,
    build_group_arguments,
)

from app.services.tls_group_intelligence import (
    normalize_group_name,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
)

from tests.local_tls_runtime import (
    create_test_certificate,
    select_local_port,
    wait_for_server,
)


HOST = "127.0.0.1"

TLS13 = TLSProtocol.TLS13

NATIVE_BINARY = (
    Path(__file__).resolve().parents[1]
    / ".venv"
    / "native-bin"
    / "tls_metadata_probe"
)


def run_native_scenario(
    openssl_binary,
    native_binary,
    certificate,
    private_key,
    server_group,
    client_group,
):

    port = select_local_port()

    group_arguments = build_group_arguments(
        server_group,
        TLS13,
    )

    build_group_arguments(
        client_group,
        TLS13,
    )

    server_command = (
        str(openssl_binary),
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
        *group_arguments,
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

        wait_for_server(process, port)

        result = run_bounded_process(
            (
                str(native_binary),
                str(port),
                str(certificate),
                client_group,
            ),
            timeout=12,
            max_output_bytes=8192,
        )

        if result.returncode != 0:

            return {
                "server_group": server_group,
                "client_group": client_group,
                "returncode": result.returncode,
                "negotiation_confirmed": False,
                "outcome": "HANDSHAKE_NOT_CONFIRMED",
            }

        metadata = json.loads(
            result.stdout.decode("utf-8")
        )

        direct_group = normalize_group_name(
            metadata.get("negotiated_group")
        )

        alternative_group = normalize_group_name(
            metadata.get("alternative_group_name")
        )

        observed_group = (
            direct_group or alternative_group
        )

        conflicting = (
            direct_group is not None
            and alternative_group is not None
            and direct_group != alternative_group
        )

        confirmed = (
            not conflicting
            and metadata.get("requested_group")
            == client_group
            and metadata.get("negotiated_protocol")
            == TLS13.value
            and metadata.get("certificate_verification")
            == "VERIFIED"
            and observed_group == client_group
        )

        return {
            "server_group": server_group,
            "client_group": client_group,
            "returncode": result.returncode,
            "native_metadata": metadata,
            "normalized_group": observed_group,
            "conflicting_group_evidence": conflicting,
            "negotiation_confirmed": confirmed,
            "outcome": (
                "NEGOTIATED"
                if confirmed
                else "INCONCLUSIVE"
            ),
            "duration_seconds": result.duration_seconds,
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


def main():

    openssl_binary = validate_openssl_binary(
        settings.openssl_binary
    )

    native_binary = NATIVE_BINARY.resolve(
        strict=True
    )

    with tempfile.TemporaryDirectory(
        prefix="tls-native-group-"
    ) as directory:

        temporary_path = Path(directory)

        certificate, private_key = (
            create_test_certificate(
                openssl_binary,
                temporary_path,
            )
        )

        results = [
            run_native_scenario(
                openssl_binary,
                native_binary,
                certificate,
                private_key,
                group.name,
                group.name,
            )
            for group in APPROVED_CLASSICAL_GROUPS
        ]

        results.append(
            run_native_scenario(
                openssl_binary,
                native_binary,
                certificate,
                private_key,
                "X25519",
                "ffdhe2048",
            )
        )

    report = {
        "source": "REAL_NATIVE_OPENSSL",
        "network_scope": "LOOPBACK_ONLY",
        "total_scenarios": len(results),
        "confirmed_negotiations": sum(
            result["negotiation_confirmed"]
            for result in results
        ),
        "temporary_directory_cleaned": (
            not temporary_path.exists()
        ),
        "results": results,
    }

    print("===== NATIVE TLS GROUP INTELLIGENCE =====")

    print(json.dumps(
        report,
        indent=4,
        allow_nan=False,
    ))

    print("NO EXTERNAL TLS CONNECTIONS REQUESTED")


if __name__ == "__main__":

    main()
