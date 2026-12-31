import json
import tempfile

from pathlib import Path
from dataclasses import dataclass

from app.core.config import settings

from app.services.openssl_executor import (
    validate_openssl_binary,
)

from app.services.bounded_process import (
    run_bounded_process,
)

from app.services.tls_certificate_executor import (
    extract_certificate_metadata,
)


# ==========================================
# 1. Approved Local Certificate Scenarios
# ==========================================

@dataclass(frozen=True, slots=True)
class CertificateScenario:

    name: str

    algorithm: str

    options: tuple[str, ...]

    expected_key: str

    expected_signature: str

    expected_classification: str

    expected_bits: int | None = None


CERTIFICATE_SCENARIOS = (
    CertificateScenario(
        "RSA_2048",
        "rsa:2048",
        (),
        "RSA",
        "RSA-SHA256",
        "CLASSICAL",
        2048,
    ),
    CertificateScenario(
        "RSA_4096",
        "rsa:4096",
        (),
        "RSA",
        "RSA-SHA256",
        "CLASSICAL",
        4096,
    ),
    CertificateScenario(
        "ECDSA_P256",
        "ec",
        ("-pkeyopt", "ec_paramgen_curve:prime256v1"),
        "EC",
        "ECDSA-SHA256",
        "CLASSICAL",
        256,
    ),
    CertificateScenario(
        "ECDSA_P384",
        "ec",
        ("-pkeyopt", "ec_paramgen_curve:secp384r1"),
        "EC",
        "ECDSA-SHA256",
        "CLASSICAL",
        384,
    ),
    CertificateScenario(
        "ED25519",
        "ED25519",
        (),
        "ED25519",
        "ED25519",
        "CLASSICAL",
    ),
    CertificateScenario(
        "ED448",
        "ED448",
        (),
        "ED448",
        "ED448",
        "CLASSICAL",
    ),
    CertificateScenario(
        "ML_DSA_44",
        "ML-DSA-44",
        (),
        "ML-DSA-44",
        "ML-DSA-44",
        "POST_QUANTUM",
    ),
    CertificateScenario(
        "ML_DSA_65",
        "ML-DSA-65",
        (),
        "ML-DSA-65",
        "ML-DSA-65",
        "POST_QUANTUM",
    ),
    CertificateScenario(
        "ML_DSA_87",
        "ML-DSA-87",
        (),
        "ML-DSA-87",
        "ML-DSA-87",
        "POST_QUANTUM",
    ),
    CertificateScenario(
        "SLH_DSA_SHA2_128S",
        "SLH-DSA-SHA2-128s",
        (),
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-128s",
        "POST_QUANTUM",
    ),
)


# ==========================================
# 2. Temporary Public Certificate Generation
# ==========================================

def generate_public_certificate(
    binary,
    directory,
    scenario,
):

    if scenario not in CERTIFICATE_SCENARIOS:

        raise ValueError(
            "UNAPPROVED_CERTIFICATE_SCENARIO"
        )

    certificate = (
        directory / f"{scenario.name}.pem"
    )

    digest_options = (
        ("-sha256",)
        if scenario.expected_key in ("RSA", "EC")
        else ()
    )

    result = run_bounded_process(
        (
            str(binary),
            "req",
            "-x509",
            "-newkey",
            scenario.algorithm,
            *scenario.options,
            *digest_options,
            "-noenc",
            "-days",
            "1",
            "-subj",
            "/CN=tls-lab.test",
            "-addext",
            (
                "subjectAltName="
                "DNS:tls-lab.test,"
                "DNS:www.tls-lab.test,"
                "IP:192.0.2.10,"
                "IP:2001:db8::10"
            ),
            "-keyout",
            "/dev/null",
            "-out",
            str(certificate),
        ),
        timeout=30,
        max_output_bytes=65536,
    )

    if (
        result.returncode != 0
        or not certificate.is_file()
    ):

        raise RuntimeError(
            "CERTIFICATE_GENERATION_FAILED"
        )

    certificate.chmod(0o600)

    return certificate


# ==========================================
# 3. Real Native Extraction Scenario
# ==========================================

def run_certificate_scenario(
    binary,
    directory,
    scenario,
):

    certificate_path = generate_public_certificate(
        binary,
        directory,
        scenario,
    )

    try:

        extraction = extract_certificate_metadata(
            certificate_path
        )

        metadata = extraction.certificate

        key = metadata.public_key_classification

        signature = metadata.signature_classification

        confirmed = (
            key.name == scenario.expected_key
            and signature.name == scenario.expected_signature
            and key.classification.value
                == scenario.expected_classification
            and signature.classification.value
                == scenario.expected_classification
            and metadata.version == 3
            and metadata.common_name == "tls-lab.test"
            and metadata.dns_sans == (
                "tls-lab.test",
                "www.tls-lab.test",
            )
            and metadata.ip_sans == (
                "192.0.2.10",
                "2001:db8::10",
            )
            and (
                scenario.expected_bits is None
                or metadata.public_key_bits
                    == scenario.expected_bits
            )
        )

        return {
            "scenario": scenario.name,
            "classification_confirmed": confirmed,
            **extraction.to_dict(),
        }

    finally:

        certificate_path.unlink(
            missing_ok=True
        )


# ==========================================
# 4. Execute All Approved Scenarios
# ==========================================

def run_all_certificate_scenarios():

    binary = validate_openssl_binary(
        settings.openssl_binary
    )

    with tempfile.TemporaryDirectory(
        prefix="tls-native-cert-runtime-"
    ) as directory:

        temporary_path = Path(directory)

        results = [
            run_certificate_scenario(
                binary,
                temporary_path,
                scenario,
            )
            for scenario in CERTIFICATE_SCENARIOS
        ]

    confirmed = [
        result
        for result in results
        if result["classification_confirmed"]
    ]

    classical = sum(
        result["certificate"][
            "public_key_classification"
        ]["classification"] == "CLASSICAL"
        for result in confirmed
    )

    pqc = sum(
        result["certificate"][
            "public_key_classification"
        ]["classification"] == "POST_QUANTUM"
        for result in confirmed
    )

    return {
        "source": "REAL_NATIVE_X509_API",
        "network_scope": "OFFLINE",
        "total_scenarios": len(results),
        "confirmed_classifications": len(confirmed),
        "confirmed_classical": classical,
        "confirmed_post_quantum": pqc,
        "temporary_directory_cleaned": (
            not temporary_path.exists()
        ),
        "private_key_files_created": 0,
        "certificate_trust": "NOT_ASSESSED",
        "tls_authentication": "NOT_ASSESSED",
        "overall_pqc_readiness": "NOT_ASSESSED",
        "results": results,
    }


def main():

    report = run_all_certificate_scenarios()

    print("===== REAL NATIVE CERTIFICATE INTELLIGENCE =====")

    print(json.dumps(
        report,
        indent=4,
        allow_nan=False,
    ))

    print("NO NETWORK CONNECTIONS REQUESTED")

    if (
        report["confirmed_classifications"]
        != report["total_scenarios"]
    ):

        raise SystemExit(1)


if __name__ == "__main__":

    main()
