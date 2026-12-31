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

from app.services.tls_probe_executor import (
    TLSProtocol,
)

from app.services.tls_group_policy import (
    build_group_arguments,
)

from app.services.tls_pqc_policy import (
    APPROVED_PQC_GROUPS,
    build_pqc_group_arguments,
    validate_pqc_group,
)

from app.services.tls_pqc_intelligence import (
    normalize_pqc_group,
)

from tests.local_tls_runtime import (
    create_test_certificate,
    select_local_port,
    wait_for_server,
)


# ==========================================
# 1. Runtime Configuration
# ==========================================

HOST = "127.0.0.1"

TLS13 = TLSProtocol.TLS13

CLIENT_TIMEOUT = 12

MAX_OUTPUT_BYTES = 8192

NATIVE_BINARY = (
    Path(__file__).resolve().parents[1]
    / ".venv"
    / "native-bin"
    / "tls_pqc_metadata_probe"
)

APPROVED_PQC_NAMES = frozenset(
    group.name
    for group in APPROVED_PQC_GROUPS
)

APPROVED_TLS13_CIPHERS = frozenset({
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
})

EXPECTED_METADATA_FIELDS = frozenset({
    "source",
    "network_scope",
    "requested_group",
    "negotiated_protocol",
    "negotiated_cipher",
    "negotiated_group_id",
    "negotiated_group",
    "alternative_group_name",
    "certificate_verification",
    "build_policy",
    "openssl_runtime_version",
})

ALLOWED_NATIVE_ERRORS = frozenset({
    "INITIALIZATION_FAILED",
    "TLS_CONFIGURATION_FAILED",
    "CA_CONFIGURATION_FAILED",
    "GROUP_CONFIGURATION_FAILED",
    "SOCKET_CONFIGURATION_FAILED",
    "CONNECTION_FAILED",
    "SSL_CONFIGURATION_FAILED",
    "HANDSHAKE_NOT_CONFIRMED",
    "CERTIFICATE_VERIFICATION_FAILED",
    "PEER_CERTIFICATE_MISSING",
    "INVALID_ARGUMENT_COUNT",
    "INVALID_PORT",
    "GROUP_NOT_APPROVED",
    "INVALID_CA_PATH",
})


# ==========================================
# 2. Restricted Server Group Policy
# ==========================================

def build_server_group_arguments(group_name):

    if group_name in APPROVED_PQC_NAMES:

        return build_pqc_group_arguments(
            group_name,
            TLS13,
        )

    return build_group_arguments(
        group_name,
        TLS13,
    )


# ==========================================
# 3. Incorrect Hostname Test Certificate
# ==========================================

def create_wrong_hostname_certificate(
    binary,
    directory,
):

    certificate = (
        directory / "wrong-host-cert.pem"
    )

    private_key = (
        directory / "wrong-host-key.pem"
    )

    command = (
        str(binary),
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-sha256",
        "-noenc",
        "-days",
        "1",
        "-subj",
        "/CN=wrong.tls-lab.test",
        "-addext",
        "subjectAltName=DNS:wrong.tls-lab.test",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-keyout",
        str(private_key),
        "-out",
        str(certificate),
    )

    result = run_bounded_process(
        command,
        timeout=15,
        max_output_bytes=65536,
    )

    if result.returncode != 0:

        raise RuntimeError(
            "TEST_CERTIFICATE_CREATION_FAILED"
        )

    private_key.chmod(0o600)

    certificate.chmod(0o600)

    return certificate, private_key


# ==========================================
# 4. Strict Native Metadata Validation
# ==========================================

def validate_native_metadata(
    metadata,
    requested_group,
):

    if not isinstance(metadata, dict):

        return False

    if set(metadata) != EXPECTED_METADATA_FIELDS:

        return False

    if metadata["source"] != "NATIVE_OPENSSL_API":

        return False

    if metadata["network_scope"] != "LOOPBACK_ONLY":

        return False

    if metadata["build_policy"] != "PQC_ENABLED":

        return False

    if metadata["requested_group"] != requested_group:

        return False

    if metadata["negotiated_protocol"] != TLS13.value:

        return False

    cipher = metadata["negotiated_cipher"]

    if (
        not isinstance(cipher, str)
        or cipher not in APPROVED_TLS13_CIPHERS
    ):

        return False

    if (
        metadata["certificate_verification"]
        != "VERIFIED"
    ):

        return False

    group_id = metadata["negotiated_group_id"]

    if (
        type(group_id) is not int
        or not 0 < group_id <= 2147483647
    ):

        return False

    direct_group = normalize_pqc_group(
        metadata["negotiated_group"]
    )

    alternative_group = normalize_pqc_group(
        metadata["alternative_group_name"]
    )

    if (
        direct_group != requested_group
        or alternative_group != requested_group
    ):

        return False

    version = metadata["openssl_runtime_version"]

    if (
        not isinstance(version, str)
        or not version
        or len(version) > 128
        or not version.isascii()
        or not all(
            character.isalnum()
            or character in ".-+_"
            for character in version
        )
    ):

        return False

    return True


# ==========================================
# 5. Safe Native Error Classification
# ==========================================

def classify_native_failure(result):

    if result.returncode not in (1, 2):

        return "EXECUTION_FAILED"

    try:

        reason = result.stderr.decode(
            "ascii",
            errors="strict",
        ).strip()

    except UnicodeDecodeError:

        return "EXECUTION_FAILED"

    if reason not in ALLOWED_NATIVE_ERRORS:

        return "EXECUTION_FAILED"

    return reason


# ==========================================
# 6. Real Native PQC Scenario
# ==========================================

def run_native_pqc_scenario(
    openssl_binary,
    native_binary,
    certificate,
    private_key,
    scenario,
    server_group,
    client_group,
):

    group_policy = validate_pqc_group(
        client_group,
        TLS13,
    )

    server_arguments = (
        build_server_group_arguments(
            server_group
        )
    )

    port = select_local_port()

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

        wait_for_server(process, port)

        result = run_bounded_process(
            (
                str(native_binary),
                str(port),
                str(certificate),
                client_group,
            ),
            timeout=CLIENT_TIMEOUT,
            max_output_bytes=MAX_OUTPUT_BYTES,
        )

        report = {
            "scenario": scenario,
            "server_group": server_group,
            "client_group": client_group,
            "returncode": result.returncode,
            "negotiation_confirmed": False,
            "duration_seconds": (
                result.duration_seconds
            ),
            "authentication_readiness": (
                "NOT_ASSESSED"
            ),
            "certificate_chain_readiness": (
                "NOT_ASSESSED"
            ),
            "overall_pqc_readiness": (
                "NOT_ASSESSED"
            ),
        }

        if result.returncode != 0:

            reason = classify_native_failure(
                result
            )

            report["reason_code"] = reason

            report["outcome"] = (
                "CERTIFICATE_ERROR"
                if reason
                == "CERTIFICATE_VERIFICATION_FAILED"
                else reason
            )

            return report

        if result.stderr:

            report["outcome"] = "INCONCLUSIVE"

            report["reason_code"] = (
                "UNEXPECTED_NATIVE_DIAGNOSTICS"
            )

            return report

        try:

            metadata = json.loads(
                result.stdout.decode(
                    "utf-8",
                    errors="strict",
                )
            )

        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
        ):

            report["outcome"] = "INCONCLUSIVE"

            report["reason_code"] = (
                "INVALID_NATIVE_METADATA"
            )

            return report

        if not validate_native_metadata(
            metadata,
            client_group,
        ):

            report["outcome"] = "INCONCLUSIVE"

            report["reason_code"] = (
                "NATIVE_EVIDENCE_VALIDATION_FAILED"
            )

            return report

        report.update({
            "outcome": "NEGOTIATED",
            "reason_code": None,
            "negotiation_confirmed": True,
            "native_metadata": metadata,
            "normalized_group": client_group,
            "key_exchange_classification": (
                group_policy.classification
            ),
            "classical_component": (
                group_policy.classical_component
            ),
            "pqc_component": (
                group_policy.pqc_component
            ),
            "kem_security_category": (
                group_policy.kem_security_category
            ),
            "pqc_key_establishment": (
                "HYBRID"
                if group_policy.classification
                == "HYBRID"
                else "STANDALONE_PQC"
            ),
            "hndl_assessment": (
                "CONDITIONALLY_MITIGATED"
            ),
        })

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
# 7. Complete Scenario Registry
# ==========================================

def run_all_native_pqc_scenarios(
    openssl_binary,
    native_binary,
    certificate,
    private_key,
    wrong_certificate,
    wrong_private_key,
):

    results = []

    for group in APPROVED_PQC_GROUPS:

        results.append(
            run_native_pqc_scenario(
                openssl_binary,
                native_binary,
                certificate,
                private_key,
                f"MATCHING_{group.name}",
                group.name,
                group.name,
            )
        )

    negative_scenarios = (
        (
            "CLASSICAL_HYBRID_MISMATCH",
            "X25519",
            "X25519MLKEM768",
        ),
        (
            "HYBRID_STANDALONE_MISMATCH",
            "X25519MLKEM768",
            "MLKEM768",
        ),
        (
            "STANDALONE_GROUP_MISMATCH",
            "MLKEM768",
            "MLKEM1024",
        ),
    )

    for (
        scenario,
        server_group,
        client_group,
    ) in negative_scenarios:

        results.append(
            run_native_pqc_scenario(
                openssl_binary,
                native_binary,
                certificate,
                private_key,
                scenario,
                server_group,
                client_group,
            )
        )

    results.append(
        run_native_pqc_scenario(
            openssl_binary,
            native_binary,
            wrong_certificate,
            wrong_private_key,
            "CERTIFICATE_HOSTNAME_MISMATCH",
            "X25519MLKEM768",
            "X25519MLKEM768",
        )
    )

    return results


# ==========================================
# 8. Runtime Report
# ==========================================

def main():

    openssl_binary = validate_openssl_binary(
        settings.openssl_binary
    )

    native_binary = NATIVE_BINARY.resolve(
        strict=True
    )

    with tempfile.TemporaryDirectory(
        prefix="tls-native-pqc-"
    ) as directory:

        temporary_path = Path(directory)

        certificate, private_key = (
            create_test_certificate(
                openssl_binary,
                temporary_path,
            )
        )

        wrong_certificate, wrong_private_key = (
            create_wrong_hostname_certificate(
                openssl_binary,
                temporary_path,
            )
        )

        results = run_all_native_pqc_scenarios(
            openssl_binary,
            native_binary,
            certificate,
            private_key,
            wrong_certificate,
            wrong_private_key,
        )

    confirmed = [
        item
        for item in results
        if item["negotiation_confirmed"]
    ]

    report = {
        "source": "REAL_NATIVE_OPENSSL",
        "network_scope": "LOOPBACK_ONLY",
        "total_scenarios": len(results),
        "confirmed_negotiations": len(confirmed),
        "confirmed_hybrid_groups": [
            item["normalized_group"]
            for item in confirmed
            if item["pqc_key_establishment"]
            == "HYBRID"
        ],
        "confirmed_standalone_groups": [
            item["normalized_group"]
            for item in confirmed
            if item["pqc_key_establishment"]
            == "STANDALONE_PQC"
        ],
        "unconfirmed_negotiations": (
            len(results) - len(confirmed)
        ),
        "certificate_errors": sum(
            item["outcome"] == "CERTIFICATE_ERROR"
            for item in results
        ),
        "openssl_runtime_versions": sorted({
            item["native_metadata"][
                "openssl_runtime_version"
            ]
            for item in confirmed
        }),
        "temporary_directory_cleaned": (
            not temporary_path.exists()
        ),
        "overall_pqc_readiness": "NOT_ASSESSED",
        "results": results,
    }

    print(
        "===== REAL NATIVE PQC INTELLIGENCE ====="
    )

    print(json.dumps(
        report,
        indent=4,
        allow_nan=False,
    ))

    print(
        "NO EXTERNAL TLS CONNECTIONS REQUESTED"
    )


if __name__ == "__main__":

    main()
