import json
import tempfile

from pathlib import Path

from app.core.config import settings

from app.services.openssl_executor import (
    validate_openssl_binary,
)

from app.services.bounded_process import (
    run_bounded_process,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
)

from tests.local_tls_runtime import (
    create_test_certificate,
)

from tests.local_cipher_runtime import (
    run_cipher_scenario,
)


TLS12 = TLSProtocol.TLS12


# ==========================================
# 1. Temporary ECDSA Certificate
# ==========================================

def create_ecdsa_test_certificate(
    binary,
    directory,
):

    certificate = directory / "ecdsa-cert.pem"

    private_key = directory / "ecdsa-key.pem"

    command = (
        binary,
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-sha256",
        "-noenc",
        "-days",
        "1",
        "-subj",
        "/CN=tls-lab.test",
        "-addext",
        "subjectAltName=DNS:tls-lab.test",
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
            "ECDSA test certificate generation failed."
        )

    private_key.chmod(0o600)

    return certificate, private_key


# ==========================================
# 2. Approved Extended Scenarios
# ==========================================

ECDSA_SCENARIOS = (
    (
        "TLS12_ECDSA_AES256",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
    ),
    (
        "TLS12_ECDSA_AES128",
        "ECDHE-ECDSA-AES128-GCM-SHA256",
    ),
    (
        "TLS12_ECDSA_CHACHA20",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
    ),
)


DHE_SCENARIOS = (
    (
        "TLS12_DHE_AES256",
        "DHE-RSA-AES256-GCM-SHA384",
    ),
    (
        "TLS12_DHE_AES128",
        "DHE-RSA-AES128-GCM-SHA256",
    ),
)


# ==========================================
# 3. Extended Runtime Execution
# ==========================================

def run_extended_cipher_scenarios(
    binary,
    directory,
):

    rsa_directory = directory / "rsa"

    ecdsa_directory = directory / "ecdsa"

    rsa_directory.mkdir(mode=0o700)

    ecdsa_directory.mkdir(mode=0o700)

    rsa_cert, rsa_key = (
        create_test_certificate(
            binary,
            rsa_directory,
        )
    )

    ecdsa_cert, ecdsa_key = (
        create_ecdsa_test_certificate(
            binary,
            ecdsa_directory,
        )
    )

    results = []

    # ECDHE-ECDSA positive scenarios.

    for name, cipher in ECDSA_SCENARIOS:

        result = run_cipher_scenario(
            binary,
            ecdsa_cert,
            ecdsa_key,
            name,
            TLS12,
            cipher,
            cipher,
        )

        result["server_certificate_family"] = (
            "ECDSA"
        )

        results.append(result)

    # DHE-RSA positive scenarios.
    # Use OpenSSL automatic DH parameters.

    for name, cipher in DHE_SCENARIOS:

        result = run_cipher_scenario(
            binary,
            rsa_cert,
            rsa_key,
            name,
            TLS12,
            cipher,
            cipher,
        )

        result["server_certificate_family"] = (
            "RSA"
        )

        results.append(result)

    # ECDSA-only cipher requested against
    # an RSA-certificate server.

    result = run_cipher_scenario(
        binary,
        rsa_cert,
        rsa_key,
        "ECDSA_CLIENT_RSA_SERVER",
        TLS12,
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
    )

    result["server_certificate_family"] = "RSA"

    results.append(result)

    # RSA-only cipher requested against
    # an ECDSA-certificate server.

    result = run_cipher_scenario(
        binary,
        ecdsa_cert,
        ecdsa_key,
        "RSA_CLIENT_ECDSA_SERVER",
        TLS12,
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
    )

    result["server_certificate_family"] = "ECDSA"

    results.append(result)

    return results


# ==========================================
# 4. Sanitized Runtime Report
# ==========================================

def main():

    binary = validate_openssl_binary(
        settings.openssl_binary
    )

    with tempfile.TemporaryDirectory(
        prefix="tls-extended-cipher-"
    ) as directory:

        temporary_path = Path(directory)

        results = run_extended_cipher_scenarios(
            binary,
            temporary_path,
        )

    report = {
        "source": "REAL_LOCAL_TLS",
        "network_scope": "LOOPBACK_ONLY",
        "total_scenarios": len(results),
        "confirmed_negotiations": sum(
            result["finding"][
                "negotiation_confirmed"
            ]
            for result in results
        ),
        "temporary_directory_cleaned": (
            not temporary_path.exists()
        ),
        "results": results,
    }

    print(
        "===== EXTENDED CIPHER INTELLIGENCE ====="
    )

    print(json.dumps(report, indent=4))

    print(
        "NO EXTERNAL TLS CONNECTIONS REQUESTED"
    )


if __name__ == "__main__":

    main()
