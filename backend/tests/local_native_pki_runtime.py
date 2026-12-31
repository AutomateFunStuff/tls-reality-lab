import json
import os
import tempfile

from dataclasses import dataclass
from pathlib import Path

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

from app.services.tls_certificate_chain_intelligence import (
    assess_certificate_chain,
)


TEST_HOSTNAME = "tls-lab.test"

MAX_OUTPUT_BYTES = 65536

GENERATION_TIMEOUT = 30


class PKIFixtureError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class KeySpecification:

    algorithm: str

    options: tuple[str, ...] = ()


RSA_2048 = KeySpecification(
    "RSA",
    ("-pkeyopt", "rsa_keygen_bits:2048"),
)

RSA_4096 = KeySpecification(
    "RSA",
    ("-pkeyopt", "rsa_keygen_bits:4096"),
)

RSA_PSS = KeySpecification(
    "RSA-PSS",
    ("-pkeyopt", "rsa_keygen_bits:2048"),
)

ECDSA_P256 = KeySpecification(
    "EC",
    ("-pkeyopt", "ec_paramgen_curve:prime256v1"),
)

ECDSA_P384 = KeySpecification(
    "EC",
    ("-pkeyopt", "ec_paramgen_curve:secp384r1"),
)

ED25519 = KeySpecification("ED25519")

ED448 = KeySpecification("ED448")

ML_DSA_44 = KeySpecification("ML-DSA-44")

ML_DSA_65 = KeySpecification("ML-DSA-65")

ML_DSA_87 = KeySpecification("ML-DSA-87")


APPROVED_KEYS = (
    RSA_2048,
    RSA_4096,
    RSA_PSS,
    ECDSA_P256,
    ECDSA_P384,
    ED25519,
    ED448,
    ML_DSA_44,
    ML_DSA_65,
    ML_DSA_87,
)


@dataclass(frozen=True, slots=True)
class PKIScenario:

    name: str

    root_key: KeySpecification

    intermediate_key: KeySpecification

    server_key: KeySpecification

    expected_profile: str

    expected_tls_signature: str


PKI_SCENARIOS = (

    PKIScenario(
        "RSA_2048",
        RSA_4096,
        RSA_2048,
        RSA_2048,
        "CLASSICAL_ONLY",
        "rsa_pss_rsae_sha256",
    ),

    PKIScenario(
        "RSA_4096",
        RSA_4096,
        RSA_2048,
        RSA_4096,
        "CLASSICAL_ONLY",
        "rsa_pss_rsae_sha384",
    ),

    PKIScenario(
        "RSA_PSS",
        RSA_4096,
        RSA_2048,
        RSA_PSS,
        "CLASSICAL_ONLY",
        "rsa_pss_pss_sha256",
    ),

    PKIScenario(
        "ECDSA_P256",
        RSA_4096,
        RSA_2048,
        ECDSA_P256,
        "CLASSICAL_ONLY",
        "ecdsa_secp256r1_sha256",
    ),

    PKIScenario(
        "ECDSA_P384",
        RSA_4096,
        RSA_2048,
        ECDSA_P384,
        "CLASSICAL_ONLY",
        "ecdsa_secp384r1_sha384",
    ),

    PKIScenario(
        "ED25519",
        RSA_4096,
        RSA_2048,
        ED25519,
        "CLASSICAL_ONLY",
        "ed25519",
    ),

    PKIScenario(
        "ED448",
        RSA_4096,
        RSA_2048,
        ED448,
        "CLASSICAL_ONLY",
        "ed448",
    ),

    PKIScenario(
        "ML_DSA_44",
        ML_DSA_87,
        ML_DSA_65,
        ML_DSA_44,
        "PQC_ONLY",
        "mldsa44",
    ),

    PKIScenario(
        "ML_DSA_65",
        ML_DSA_87,
        ML_DSA_65,
        ML_DSA_65,
        "PQC_ONLY",
        "mldsa65",
    ),

    PKIScenario(
        "ML_DSA_87",
        ML_DSA_87,
        ML_DSA_65,
        ML_DSA_87,
        "PQC_ONLY",
        "mldsa87",
    ),

    PKIScenario(
        "MIXED_RSA_ML_DSA",
        RSA_4096,
        ML_DSA_65,
        ML_DSA_65,
        "MIXED",
        "mldsa65",
    ),
)


ROOT_EXTENSIONS = (
    "basicConstraints=critical,CA:TRUE,pathlen:1",
    "keyUsage=critical,keyCertSign,cRLSign",
    "subjectKeyIdentifier=hash",
    "authorityKeyIdentifier=keyid:always",
)


INTERMEDIATE_EXTENSIONS = """[ca_extensions]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
"""


SERVER_EXTENSIONS = """[server_extensions]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=DNS:tls-lab.test
"""


@dataclass(frozen=True, slots=True)
class PKIFixture:

    scenario: PKIScenario

    root_certificate: Path

    intermediate_certificate: Path

    server_certificate: Path

    server_private_key: Path


def execute_command(binary, arguments, reason):

    result = run_bounded_process(
        (str(binary), *arguments),
        timeout=GENERATION_TIMEOUT,
        max_output_bytes=MAX_OUTPUT_BYTES,
    )

    if result.returncode != 0:

        raise PKIFixtureError(reason)

    return result


def protect_file(path):

    if not path.is_file():

        raise PKIFixtureError(
            "EXPECTED_FIXTURE_FILE_MISSING"
        )

    os.chmod(path, 0o600)


def generate_private_key(
    binary,
    path,
    specification,
):

    if specification not in APPROVED_KEYS:

        raise PKIFixtureError(
            "UNAPPROVED_KEY_SPECIFICATION"
        )

    execute_command(
        binary,
        (
            "genpkey",
            "-algorithm",
            specification.algorithm,
            *specification.options,
            "-out",
            str(path),
        ),
        "PRIVATE_KEY_GENERATION_FAILED",
    )

    protect_file(path)


def digest_arguments(specification):

    if specification.algorithm in (
        "RSA",
        "RSA-PSS",
        "EC",
    ):

        return ("-sha256",)

    # EdDSA and ML-DSA do not use
    # an externally selected digest here.

    return ()


def create_root_certificate(
    binary,
    key,
    certificate,
    specification,
):

    arguments = [
        "req",
        "-new",
        "-x509",
        "-key",
        str(key),
        "-days",
        "7",
        "-subj",
        "/CN=TLS Reality Lab Root CA",
        *digest_arguments(specification),
        "-out",
        str(certificate),
    ]

    for extension in ROOT_EXTENSIONS:

        arguments.extend(
            ("-addext", extension)
        )

    execute_command(
        binary,
        tuple(arguments),
        "ROOT_CERTIFICATE_GENERATION_FAILED",
    )

    protect_file(certificate)


def create_certificate_request(
    binary,
    key,
    request,
    subject,
    specification,
):

    execute_command(
        binary,
        (
            "req",
            "-new",
            "-key",
            str(key),
            "-subj",
            subject,
            *digest_arguments(specification),
            "-out",
            str(request),
        ),
        "CERTIFICATE_REQUEST_GENERATION_FAILED",
    )

    protect_file(request)


def issue_certificate(
    binary,
    request,
    issuer_certificate,
    issuer_key,
    issuer_specification,
    certificate,
    extension_file,
    extension_section,
    days,
):

    execute_command(
        binary,
        (
            "x509",
            "-req",
            "-in",
            str(request),
            "-CA",
            str(issuer_certificate),
            "-CAkey",
            str(issuer_key),
            "-CAcreateserial",
            "-days",
            str(days),
            *digest_arguments(
                issuer_specification
            ),
            "-extfile",
            str(extension_file),
            "-extensions",
            extension_section,
            "-out",
            str(certificate),
        ),
        "CERTIFICATE_ISSUANCE_FAILED",
    )

    protect_file(certificate)


def verify_certificate_path(
    binary,
    fixture,
):

    execute_command(
        binary,
        (
            "verify",
            "-no-CAfile",
            "-no-CApath",
            "-no-CAstore",
            "-CAfile",
            str(fixture.root_certificate),
            "-untrusted",
            str(
                fixture.intermediate_certificate
            ),
            "-x509_strict",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            TEST_HOSTNAME,
            str(fixture.server_certificate),
        ),
        "CERTIFICATE_PATH_VERIFICATION_FAILED",
    )


def create_pki_fixture(
    binary,
    directory,
    scenario,
):

    if scenario not in PKI_SCENARIOS:

        raise PKIFixtureError(
            "UNAPPROVED_PKI_SCENARIO"
        )

    directory = Path(directory)

    directory.mkdir(
        mode=0o700,
        parents=False,
        exist_ok=False,
    )

    root_key = directory / "root-key.pem"

    root_certificate = (
        directory / "root-cert.pem"
    )

    intermediate_key = (
        directory / "intermediate-key.pem"
    )

    intermediate_certificate = (
        directory / "intermediate-cert.pem"
    )

    intermediate_request = (
        directory / "intermediate.csr"
    )

    server_key = directory / "server-key.pem"

    server_certificate = (
        directory / "server-cert.pem"
    )

    server_request = directory / "server.csr"

    intermediate_config = (
        directory / "intermediate.cnf"
    )

    server_config = directory / "server.cnf"

    intermediate_config.write_text(
        INTERMEDIATE_EXTENSIONS,
        encoding="ascii",
    )

    server_config.write_text(
        SERVER_EXTENSIONS,
        encoding="ascii",
    )

    protect_file(intermediate_config)
    protect_file(server_config)

    try:

        generate_private_key(
            binary,
            root_key,
            scenario.root_key,
        )

        create_root_certificate(
            binary,
            root_key,
            root_certificate,
            scenario.root_key,
        )

        generate_private_key(
            binary,
            intermediate_key,
            scenario.intermediate_key,
        )

        create_certificate_request(
            binary,
            intermediate_key,
            intermediate_request,
            "/CN=TLS Reality Lab Intermediate CA",
            scenario.intermediate_key,
        )

        issue_certificate(
            binary,
            intermediate_request,
            root_certificate,
            root_key,
            scenario.root_key,
            intermediate_certificate,
            intermediate_config,
            "ca_extensions",
            3,
        )

        generate_private_key(
            binary,
            server_key,
            scenario.server_key,
        )

        create_certificate_request(
            binary,
            server_key,
            server_request,
            "/CN=tls-lab.test",
            scenario.server_key,
        )

        issue_certificate(
            binary,
            server_request,
            intermediate_certificate,
            intermediate_key,
            scenario.intermediate_key,
            server_certificate,
            server_config,
            "server_extensions",
            1,
        )

        fixture = PKIFixture(
            scenario=scenario,
            root_certificate=root_certificate,
            intermediate_certificate=(
                intermediate_certificate
            ),
            server_certificate=server_certificate,
            server_private_key=server_key,
        )

        verify_certificate_path(
            binary,
            fixture,
        )

        return fixture

    except BaseException:

        server_key.unlink(missing_ok=True)

        raise

    finally:

        # Issuing keys are no longer required.
        # Only the temporary server key remains
        # for the future loopback TLS execution.

        root_key.unlink(missing_ok=True)

        intermediate_key.unlink(
            missing_ok=True
        )


def assess_pki_fixture(fixture):

    certificates = tuple(
        extract_certificate_metadata(path)
        .certificate

        for path in (
            fixture.server_certificate,
            fixture.intermediate_certificate,
            fixture.root_certificate,
        )
    )

    chain = assess_certificate_chain(
        certificates
    )

    report = chain.to_dict()

    if (
        report["algorithm_profile"]
        != fixture.scenario.expected_profile
    ):

        raise PKIFixtureError(
            "UNEXPECTED_CHAIN_ALGORITHM_PROFILE"
        )

    if report["chain_length"] != 3:

        raise PKIFixtureError(
            "UNEXPECTED_CHAIN_LENGTH"
        )

    leaf, intermediate, root = certificates

    if TEST_HOSTNAME not in leaf.dns_sans:

        raise PKIFixtureError(
            "EXPECTED_SERVER_SAN_MISSING"
        )

    if (
        leaf.issuer != intermediate.subject
        or intermediate.issuer != root.subject
    ):

        raise PKIFixtureError(
            "CERTIFICATE_ISSUER_MISMATCH"
        )

    return {
        "scenario": fixture.scenario.name,
        "path_verification": "PASSED",
        "chain_length": 3,
        "algorithm_profile": (
            report["algorithm_profile"]
        ),
        "root_public_key": (
            root.public_key_classification.name
        ),
        "intermediate_public_key": (
            intermediate.public_key_classification.name
        ),
        "intermediate_issuer_signature": (
            intermediate.signature_classification.name
        ),
        "server_public_key": (
            leaf.public_key_classification.name
        ),
        "server_issuer_signature": (
            leaf.signature_classification.name
        ),
        "expected_tls_signature": (
            fixture.scenario.expected_tls_signature
        ),
        "tls_authentication": "NOT_ASSESSED",
        "overall_pqc_readiness": "NOT_ASSESSED",
    }


def run_all_pki_scenarios():

    binary = str(
        validate_openssl_binary(
            settings.openssl_binary
        )
    )

    results = []

    with tempfile.TemporaryDirectory(
        prefix="tls-pki-lab-"
    ) as temporary:

        directory = Path(temporary)

        for scenario in PKI_SCENARIOS:

            fixture = create_pki_fixture(
                binary,
                directory / scenario.name,
                scenario,
            )

            try:

                report = assess_pki_fixture(
                    fixture
                )

                results.append(report)

                print(
                    "PASS:",
                    scenario.name,
                    report["algorithm_profile"],
                    flush=True,
                )

            finally:

                fixture.server_private_key.unlink(
                    missing_ok=True
                )

        if list(directory.rglob("*-key.pem")):

            raise PKIFixtureError(
                "TEMPORARY_PRIVATE_KEYS_REMAIN"
            )

    return {
        "source": "REAL_OPENSSL_PKI_FIXTURES",
        "network_scope": "OFFLINE",
        "total_scenarios": len(PKI_SCENARIOS),
        "confirmed_scenarios": len(results),
        "classical_chains": sum(
            item["algorithm_profile"]
            == "CLASSICAL_ONLY"
            for item in results
        ),
        "pqc_chains": sum(
            item["algorithm_profile"]
            == "PQC_ONLY"
            for item in results
        ),
        "mixed_chains": sum(
            item["algorithm_profile"]
            == "MIXED"
            for item in results
        ),
        "temporary_directory_cleaned": (
            not directory.exists()
        ),
        "tls_authentication": "NOT_ASSESSED",
        "overall_pqc_readiness": "NOT_ASSESSED",
        "scenarios": results,
    }


def main():

    report = run_all_pki_scenarios()

    print()

    print(json.dumps(
        report,
        indent=2,
        allow_nan=False,
    ))


if __name__ == "__main__":

    main()
