import json
import subprocess
import tempfile

from contextlib import contextmanager
from pathlib import Path

from app.core.config import settings

from app.services.openssl_executor import (
    validate_openssl_binary,
)

from app.services.tls_authentication_executor import (
    AuthenticationExecutionError,
    execute_native_authentication,
)

from app.services.tls_certificate_executor import (
    extract_certificate_metadata,
)

from app.services.tls_certificate_metadata import (
    parse_certificate_metadata,
)

from app.services.tls_certificate_chain_intelligence import (
    assess_certificate_chain,
    ChainSource,
)

from tests.local_native_pki_runtime import (
    PKI_SCENARIOS,
    create_pki_fixture,
)

from tests.local_tls_runtime import (
    select_local_port,
    wait_for_server,
)


HOST = "127.0.0.1"

CLASSICAL_GROUP = "X25519"

HYBRID_GROUP = "X25519MLKEM768"

ENVIRONMENT = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C",
    "LC_ALL": "C",
    "OPENSSL_CONF": "/dev/null",
}


class AuthenticationRuntimeError(RuntimeError):
    pass


def require(condition, reason):

    if not condition:

        raise AuthenticationRuntimeError(reason)


@contextmanager
def local_authentication_server(
    binary,
    fixture,
    group,
    signature=None,
):

    require(
        group in (
            CLASSICAL_GROUP,
            HYBRID_GROUP,
        ),
        "UNAPPROVED_RUNTIME_GROUP",
    )

    if signature is None:

        signature = (
            fixture.scenario.expected_tls_signature
        )

    approved_signatures = {
        scenario.expected_tls_signature
        for scenario in PKI_SCENARIOS
    }

    require(
        signature in approved_signatures,
        "UNAPPROVED_RUNTIME_SIGNATURE",
    )

    port = select_local_port()

    server = subprocess.Popen(
        [
            str(binary),
            "s_server",
            "-accept",
            f"{HOST}:{port}",
            "-cert",
            str(fixture.server_certificate),
            "-key",
            str(fixture.server_private_key),
            "-cert_chain",
            str(
                fixture.intermediate_certificate
            ),
            "-tls1_3",
            "-groups",
            group,
            "-sigalgs",
            signature,
            "-no_ticket",
            "-quiet",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=ENVIRONMENT,
        close_fds=True,
    )

    try:

        wait_for_server(server, port)

        yield port

    finally:

        if server.poll() is None:

            server.terminate()

            try:

                server.wait(timeout=3)

            except subprocess.TimeoutExpired:

                server.kill()

                server.wait(timeout=3)


def validate_chain_extensions(evidence):

    verified = evidence["verified_chain"]

    leaf = verified[0]["extensions"]

    intermediate = verified[1]["extensions"]

    root = verified[2]["extensions"]

    require(
        leaf["basic_constraints_present"] is True
        and leaf["basic_constraints_critical"] is True
        and leaf["basic_constraints_ca"] is False
        and leaf["path_length_constraint"] is None
        and leaf["openssl_ca_classification"] == 0,
        "INVALID_LEAF_CONSTRAINTS",
    )

    require(
        leaf["key_usage_present"] is True
        and leaf["key_usage_critical"] is True
        and leaf["digital_signature"] is True
        and leaf["key_cert_sign"] is False
        and leaf["crl_sign"] is False,
        "INVALID_LEAF_KEY_USAGE",
    )

    require(
        leaf["extended_key_usage_present"] is True
        and leaf["extended_key_usage_oids"]
        == ["1.3.6.1.5.5.7.3.1"],
        "INVALID_SERVER_EXTENDED_KEY_USAGE",
    )

    for extensions, path_length in (
        (intermediate, 0),
        (root, 1),
    ):

        require(
            extensions["basic_constraints_present"]
            is True
            and extensions[
                "basic_constraints_critical"
            ] is True
            and extensions[
                "basic_constraints_ca"
            ] is True
            and extensions[
                "path_length_constraint"
            ] == path_length
            and extensions[
                "openssl_ca_classification"
            ] == 1,
            "INVALID_CA_CONSTRAINTS",
        )

        require(
            extensions["key_usage_present"] is True
            and extensions["key_usage_critical"] is True
            and extensions["key_cert_sign"] is True
            and extensions["crl_sign"] is True,
            "INVALID_CA_KEY_USAGE",
        )

        require(
            extensions[
                "extended_key_usage_present"
            ] is False,
            "UNEXPECTED_CA_EXTENDED_KEY_USAGE",
        )


def validate_fixture_identity(
    evidence,
    fixture,
):

    expected = tuple(
        extract_certificate_metadata(path)
        .certificate.sha256_fingerprint

        for path in (
            fixture.server_certificate,
            fixture.intermediate_certificate,
            fixture.root_certificate,
        )
    )

    peer = tuple(
        parse_certificate_metadata(
            record["certificate"]
        ).sha256_fingerprint

        for record in evidence["peer_chain"]
    )

    verified = tuple(
        parse_certificate_metadata(
            record["certificate"]
        ).sha256_fingerprint

        for record in evidence["verified_chain"]
    )

    require(
        peer == expected[:2],
        "PEER_CHAIN_FIXTURE_MISMATCH",
    )

    require(
        verified == expected,
        "VERIFIED_CHAIN_FIXTURE_MISMATCH",
    )


def run_authentication_scenario(
    binary,
    fixture,
    group,
    scenario_name=None,
):

    scenario = fixture.scenario

    with local_authentication_server(
        binary,
        fixture,
        group,
    ) as port:

        report = execute_native_authentication(
            port,
            fixture.root_certificate,
            group,
        )

    evidence = report["native_evidence"]

    authentication = report[
        "authentication_assessment"
    ]

    require(
        report["evidence_validation"] == "PASSED",
        "EVIDENCE_VALIDATION_FAILED",
    )

    require(
        authentication["outcome"] == "CONFIRMED",
        "AUTHENTICATION_NOT_CONFIRMED",
    )

    require(
        authentication["server_handshake_signature"]
        == scenario.expected_tls_signature,
        "HANDSHAKE_SIGNATURE_MISMATCH",
    )

    expected_classification = (
        "POST_QUANTUM"
        if scenario.expected_tls_signature.startswith(
            "mldsa"
        )
        else "CLASSICAL"
    )

    require(
        authentication[
            "server_authentication_classification"
        ] == expected_classification,
        "AUTHENTICATION_CLASSIFICATION_MISMATCH",
    )

    require(
        evidence["peer_chain_length"] == 2
        and evidence["verified_chain_length"] == 3,
        "UNEXPECTED_CERTIFICATE_CHAIN_LENGTH",
    )

    require(
        evidence["handshake_completed"] is True
        and evidence["session_reused"] is False
        and evidence["trust_anchor_matches"] is True
        and evidence["hostname_verification"]
        == "VERIFIED"
        and evidence["certificate_verification"]
        == "VERIFIED",
        "HANDSHAKE_VERIFICATION_FAILED",
    )

    validate_fixture_identity(
        evidence,
        fixture,
    )

    validate_chain_extensions(evidence)

    verified_certificates = tuple(
        parse_certificate_metadata(
            record["certificate"]
        )

        for record in evidence["verified_chain"]
    )

    peer_certificates = tuple(
        parse_certificate_metadata(
            record["certificate"]
        )

        for record in evidence["peer_chain"]
    )

    # Existing chain intelligence assesses metadata.
    # Do not mislabel it as independent path
    # verification or overall PQC readiness.

    verified_profile = assess_certificate_chain(
        verified_certificates,
    ).to_dict()

    peer_profile = assess_certificate_chain(
        peer_certificates,
        source=ChainSource.PEER_PRESENTED,
    ).to_dict()

    require(
        verified_profile["algorithm_profile"]
        == scenario.expected_profile,
        "VERIFIED_CHAIN_PROFILE_MISMATCH",
    )

    leaf = verified_certificates[0]

    return {
        "scenario": (
            scenario_name or scenario.name
        ),
        "outcome": "CONFIRMED",
        "protocol": evidence[
            "negotiated_protocol"
        ],
        "cipher": evidence[
            "negotiated_cipher"
        ],
        "requested_group": group,
        "negotiated_group": evidence[
            "negotiated_group"
        ],
        "server_handshake_signature": (
            authentication[
                "server_handshake_signature"
            ]
        ),
        "authentication_classification": (
            expected_classification
        ),
        "pqc_server_authentication": (
            authentication[
                "pqc_server_authentication"
            ]
        ),
        "server_public_key": (
            leaf.public_key_classification.name
        ),
        "server_issuer_signature": (
            leaf.signature_classification.name
        ),
        "peer_chain_length": 2,
        "verified_chain_length": 3,
        "peer_chain_algorithm_profile": (
            peer_profile["algorithm_profile"]
        ),
        "verified_chain_algorithm_profile": (
            verified_profile["algorithm_profile"]
        ),
        "certificate_verification": "VERIFIED",
        "hostname_verification": "VERIFIED",
        "fixture_identity_validation": "PASSED",
        "certificate_extension_validation": "PASSED",
        "evidence_validation": "PASSED",
        "session_reused": False,
        "native_output_bytes": report[
            "native_output_bytes"
        ],
        "duration_seconds": report[
            "duration_seconds"
        ],
        "revocation_status": "NOT_ASSESSED",
        "client_authentication": "NOT_ASSESSED",
        "overall_pqc_readiness": "NOT_ASSESSED",
    }


def run_rejection_scenario(
    binary,
    fixture,
    *,
    name,
    trust_anchor,
    signature,
    expected_error,
):

    with local_authentication_server(
        binary,
        fixture,
        HYBRID_GROUP,
        signature=signature,
    ) as port:

        try:

            execute_native_authentication(
                port,
                trust_anchor,
                HYBRID_GROUP,
            )

        except AuthenticationExecutionError as error:

            require(
                str(error) == expected_error,
                "UNEXPECTED_REJECTION_REASON",
            )

            return {
                "scenario": name,
                "outcome": "REJECTED",
                "reason_code": str(error),
                "authentication_confirmed": False,
                "overall_pqc_readiness":
                    "NOT_ASSESSED",
            }

        raise AuthenticationRuntimeError(
            "EXPECTED_HANDSHAKE_REJECTION_MISSING"
        )


def run_all_authentication_scenarios():

    binary = str(
        validate_openssl_binary(
            settings.openssl_binary
        )
    )

    results = []

    rejections = []

    with tempfile.TemporaryDirectory(
        prefix="tls-authentication-matrix-"
    ) as temporary:

        directory = Path(temporary)

        fixtures = {}

        try:

            for scenario in PKI_SCENARIOS:

                fixture = create_pki_fixture(
                    binary,
                    directory / scenario.name,
                    scenario,
                )

                fixtures[scenario.name] = fixture

                group = (
                    CLASSICAL_GROUP
                    if scenario.name == "RSA_2048"
                    else HYBRID_GROUP
                )

                result = run_authentication_scenario(
                    binary,
                    fixture,
                    group,
                )

                results.append(result)

                print(
                    "PASS:",
                    result["scenario"],
                    result[
                        "server_handshake_signature"
                    ],
                    result[
                        "authentication_classification"
                    ],
                    flush=True,
                )

            result = run_authentication_scenario(
                binary,
                fixtures["ML_DSA_65"],
                CLASSICAL_GROUP,
                scenario_name=(
                    "ML_DSA_65_CLASSICAL_EXCHANGE"
                ),
            )

            results.append(result)

            print(
                "PASS:",
                result["scenario"],
                result[
                    "server_handshake_signature"
                ],
                flush=True,
            )

            rsa_fixture = fixtures["RSA_2048"]

            wrong_anchor = fixtures[
                "ML_DSA_87"
            ].root_certificate

            rejection = run_rejection_scenario(
                binary,
                rsa_fixture,
                name="UNTRUSTED_ROOT",
                trust_anchor=wrong_anchor,
                signature="rsa_pss_rsae_sha256",
                expected_error=(
                    "CERTIFICATE_VERIFICATION_FAILED"
                ),
            )

            rejections.append(rejection)

            print(
                "PASS:",
                rejection["scenario"],
                rejection["reason_code"],
                flush=True,
            )

            rejection = run_rejection_scenario(
                binary,
                rsa_fixture,
                name="INCOMPATIBLE_SIGNATURE",
                trust_anchor=(
                    rsa_fixture.root_certificate
                ),
                signature="mldsa65",
                expected_error=(
                    "NATIVE_AUTHENTICATION_FAILED"
                ),
            )

            rejections.append(rejection)

            print(
                "PASS:",
                rejection["scenario"],
                rejection["reason_code"],
                flush=True,
            )

        finally:

            for fixture in fixtures.values():

                fixture.server_private_key.unlink(
                    missing_ok=True
                )

        require(
            not list(
                directory.rglob("*-key.pem")
            ),
            "TEMPORARY_PRIVATE_KEYS_REMAIN",
        )

    return {
        "source": "REAL_NATIVE_TLS_AUTHENTICATION",
        "network_scope": "LOOPBACK_ONLY",
        "confirmed_scenarios": len(results),
        "rejected_scenarios": len(rejections),
        "total_scenarios": (
            len(results) + len(rejections)
        ),
        "classical_authentication": sum(
            result["authentication_classification"]
            == "CLASSICAL"
            for result in results
        ),
        "pqc_authentication": sum(
            result["authentication_classification"]
            == "POST_QUANTUM"
            for result in results
        ),
        "temporary_directory_cleaned": (
            not directory.exists()
        ),
        "overall_pqc_readiness": "NOT_ASSESSED",
        "scenarios": results,
        "rejections": rejections,
    }


def main():

    report = run_all_authentication_scenarios()

    print()

    print(json.dumps(
        report,
        indent=2,
        allow_nan=False,
    ))


if __name__ == "__main__":

    main()
