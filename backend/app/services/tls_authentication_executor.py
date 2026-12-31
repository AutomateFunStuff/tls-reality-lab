import json
import math
import os
import re
import stat

from pathlib import Path

from app.services.bounded_process import (
    run_bounded_process,
    ProcessExecutionError,
    ProcessTimeoutError,
    ProcessOutputLimitError,
)

from app.services.tls_certificate_metadata import (
    CertificateMetadataError,
    parse_certificate_metadata,
)

from app.services.tls_authentication_intelligence import (
    TLSAuthenticationEvidence,
    assess_tls_authentication,
)


MAX_OUTPUT_BYTES = 262144

MAX_CERTIFICATE_BYTES = 262144

MAX_CHAIN_CERTIFICATES = 10

NATIVE_TIMEOUT_SECONDS = 12

NATIVE_BINARY = (
    Path(__file__).resolve().parents[2]
    / ".venv"
    / "native-bin"
    / "tls_authentication_probe"
)


APPROVED_GROUPS = frozenset({
    "X25519",
    "secp256r1",
    "X448",
    "secp384r1",
    "secp521r1",
    "ffdhe2048",
    "ffdhe3072",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
})


APPROVED_CIPHERS = frozenset({
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
})


GROUP_ALIASES = {
    group.lower(): group
    for group in APPROVED_GROUPS
}

GROUP_ALIASES.update({
    "prime256v1": "secp256r1",
    "p-256": "secp256r1",
    "p-384": "secp384r1",
    "p-521": "secp521r1",
})


EVIDENCE_FIELDS = frozenset({
    "source",
    "network_scope",
    "openssl_runtime_version",
    "requested_group",
    "negotiated_protocol",
    "negotiated_cipher",
    "negotiated_group_id",
    "negotiated_group",
    "alternative_group_name",
    "peer_signature_scheme",
    "handshake_completed",
    "session_reused",
    "certificate_verification",
    "hostname_verification",
    "trust_anchor_matches",
    "peer_chain_length",
    "verified_chain_length",
    "leaf_certificate",
    "peer_chain",
    "verified_chain",
    "revocation_status",
    "client_authentication",
    "overall_pqc_readiness",
})


RECORD_FIELDS = frozenset({
    "certificate",
    "extensions",
})


EXTENSION_FIELDS = frozenset({
    "basic_constraints_present",
    "basic_constraints_critical",
    "basic_constraints_ca",
    "path_length_constraint",
    "openssl_ca_classification",
    "key_usage_present",
    "key_usage_critical",
    "digital_signature",
    "key_cert_sign",
    "crl_sign",
    "extended_key_usage_present",
    "extended_key_usage_critical",
    "extended_key_usage_oids",
})


class AuthenticationExecutionError(ValueError):
    pass


def require(condition, reason):

    if not condition:
        raise AuthenticationExecutionError(reason)


def reject_duplicate_fields(pairs):

    result = {}

    for key, value in pairs:

        require(
            key not in result,
            "DUPLICATE_JSON_FIELD",
        )

        result[key] = value

    return result


def reject_json_constant(value):

    raise AuthenticationExecutionError(
        "INVALID_JSON_CONSTANT"
    )


def validate_exact_fields(value, fields, reason):

    require(
        type(value) is dict
        and value.keys() == fields,
        reason,
    )


def validate_identifier(value):

    require(
        type(value) is str
        and 1 <= len(value) <= 128
        and value.isascii()
        and all(
            char.isalnum()
            or char in "_.-+"
            for char in value
        ),
        "INVALID_IDENTIFIER",
    )

    return value


def validate_boolean(value):

    require(
        type(value) is bool,
        "INVALID_BOOLEAN",
    )


def validate_integer(value, minimum, maximum):

    require(
        type(value) is int
        and minimum <= value <= maximum,
        "INVALID_INTEGER",
    )


def normalize_group(value):

    validate_identifier(value)

    return GROUP_ALIASES.get(value.lower())


def validate_extension_presence(
    extensions,
    presence_field,
    dependent_fields,
):

    present = extensions[presence_field]

    validate_boolean(present)

    if not present:

        require(
            all(
                extensions[field] is None
                for field in dependent_fields
            ),
            "ABSENT_EXTENSION_HAS_VALUES",
        )


def validate_extensions(extensions):

    validate_exact_fields(
        extensions,
        EXTENSION_FIELDS,
        "INVALID_EXTENSION_FIELDS",
    )

    validate_extension_presence(
        extensions,
        "basic_constraints_present",
        (
            "basic_constraints_critical",
            "basic_constraints_ca",
            "path_length_constraint",
        ),
    )

    if extensions["basic_constraints_present"]:

        validate_boolean(
            extensions["basic_constraints_critical"]
        )

        validate_boolean(
            extensions["basic_constraints_ca"]
        )

        path_length = extensions[
            "path_length_constraint"
        ]

        if path_length is not None:

            validate_integer(
                path_length,
                0,
                2147483647,
            )

            require(
                extensions["basic_constraints_ca"]
                is True,
                "PATH_LENGTH_ON_NON_CA",
            )

    require(
        type(extensions["openssl_ca_classification"])
        is int
        and extensions["openssl_ca_classification"]
        in (0, 1, 3, 4, 5),
        "INVALID_CA_CLASSIFICATION",
    )

    validate_extension_presence(
        extensions,
        "key_usage_present",
        (
            "key_usage_critical",
            "digital_signature",
            "key_cert_sign",
            "crl_sign",
        ),
    )

    if extensions["key_usage_present"]:

        for field in (
            "key_usage_critical",
            "digital_signature",
            "key_cert_sign",
            "crl_sign",
        ):

            validate_boolean(extensions[field])

    validate_extension_presence(
        extensions,
        "extended_key_usage_present",
        (
            "extended_key_usage_critical",
            "extended_key_usage_oids",
        ),
    )

    if extensions["extended_key_usage_present"]:

        validate_boolean(
            extensions["extended_key_usage_critical"]
        )

        oids = extensions[
            "extended_key_usage_oids"
        ]

        require(
            type(oids) is list
            and 1 <= len(oids) <= 32,
            "INVALID_EKU_COLLECTION",
        )

        for oid in oids:

            require(
                type(oid) is str
                and 1 <= len(oid) <= 128
                and re.fullmatch(
                    r"[0-2](?:\.(?:0|[1-9][0-9]*))+",
                    oid,
                ) is not None,
                "INVALID_EKU_OID",
            )

        require(
            len(oids) == len(set(oids)),
            "DUPLICATE_EKU_OID",
        )

    return dict(extensions)


def validate_certificate_record(record):

    validate_exact_fields(
        record,
        RECORD_FIELDS,
        "INVALID_CERTIFICATE_RECORD",
    )

    try:

        certificate = parse_certificate_metadata(
            record["certificate"]
        )

    except CertificateMetadataError:

        raise AuthenticationExecutionError(
            "INVALID_CERTIFICATE_METADATA"
        ) from None

    validate_extensions(
        record["extensions"]
    )

    return certificate


def validate_chain(chain, expected_length):

    validate_integer(
        expected_length,
        1,
        MAX_CHAIN_CERTIFICATES,
    )

    require(
        type(chain) is list
        and len(chain) == expected_length,
        "CHAIN_LENGTH_MISMATCH",
    )

    certificates = tuple(
        validate_certificate_record(record)
        for record in chain
    )

    fingerprints = tuple(
        certificate.sha256_fingerprint
        for certificate in certificates
    )

    require(
        len(fingerprints)
        == len(set(fingerprints)),
        "DUPLICATE_CHAIN_CERTIFICATE",
    )

    return certificates


def validate_native_evidence(
    evidence,
    requested_group,
    *,
    expected_anchor_fingerprint,
):

    require(
        type(requested_group) is str
        and requested_group in APPROVED_GROUPS,
        "GROUP_NOT_APPROVED",
    )

    require(
        type(expected_anchor_fingerprint) is str
        and re.fullmatch(
            r"[A-Fa-f0-9]{64}",
            expected_anchor_fingerprint,
        ) is not None,
        "INVALID_EXPECTED_TRUST_ANCHOR",
    )

    validate_exact_fields(
        evidence,
        EVIDENCE_FIELDS,
        "INVALID_EVIDENCE_FIELDS",
    )

    expected_values = {
        "source":
            "NATIVE_OPENSSL_AUTHENTICATION_API",
        "network_scope": "LOOPBACK_ONLY",
        "requested_group": requested_group,
        "negotiated_protocol": "TLSv1.3",
        "certificate_verification": "VERIFIED",
        "hostname_verification": "VERIFIED",
        "revocation_status": "NOT_ASSESSED",
        "client_authentication": "NOT_ASSESSED",
        "overall_pqc_readiness": "NOT_ASSESSED",
    }

    for field, expected in expected_values.items():

        require(
            type(evidence[field]) is str
            and evidence[field] == expected,
            "UNEXPECTED_EVIDENCE_VALUE",
        )

    validate_identifier(
        evidence["openssl_runtime_version"]
    )

    require(
        type(evidence["negotiated_cipher"]) is str
        and evidence["negotiated_cipher"]
        in APPROVED_CIPHERS,
        "UNAPPROVED_NEGOTIATED_CIPHER",
    )

    validate_integer(
        evidence["negotiated_group_id"],
        1,
        2147483647,
    )

    for field in (
        "negotiated_group",
        "alternative_group_name",
    ):

        require(
            normalize_group(evidence[field])
            == requested_group,
            "NEGOTIATED_GROUP_MISMATCH",
        )

    require(
        evidence["handshake_completed"] is True,
        "HANDSHAKE_NOT_COMPLETED",
    )

    require(
        evidence["session_reused"] is False,
        "RESUMED_SESSION_REJECTED",
    )

    require(
        evidence["trust_anchor_matches"] is True,
        "TRUST_ANCHOR_MISMATCH",
    )

    signature = evidence[
        "peer_signature_scheme"
    ]

    if signature is not None:

        validate_identifier(signature)

        require(
            all(
                char.isalnum() or char in "_-"
                for char in signature
            ),
            "INVALID_SIGNATURE_IDENTIFIER",
        )

    leaf = validate_certificate_record(
        evidence["leaf_certificate"]
    )

    peer_chain = validate_chain(
        evidence["peer_chain"],
        evidence["peer_chain_length"],
    )

    verified_chain = validate_chain(
        evidence["verified_chain"],
        evidence["verified_chain_length"],
    )

    require(
        leaf == peer_chain[0]
        and leaf == verified_chain[0],
        "LEAF_CERTIFICATE_MISMATCH",
    )

    require(
        evidence["leaf_certificate"]
        == evidence["peer_chain"][0]
        == evidence["verified_chain"][0],
        "LEAF_RECORD_MISMATCH",
    )

    require(
        verified_chain[-1].sha256_fingerprint
        == expected_anchor_fingerprint.upper(),
        "VERIFIED_ANCHOR_FINGERPRINT_MISMATCH",
    )

    # The same fingerprint must not have
    # conflicting metadata across the chains.

    known_records = {}

    for record in (
        evidence["peer_chain"]
        + evidence["verified_chain"]
    ):

        fingerprint = record["certificate"][
            "sha256_fingerprint"
        ].upper()

        if fingerprint in known_records:

            require(
                record == known_records[fingerprint],
                "CONFLICTING_CERTIFICATE_RECORD",
            )

        known_records[fingerprint] = record

    return assess_tls_authentication(
        TLSAuthenticationEvidence(
            protocol=evidence["negotiated_protocol"],
            handshake_completed=True,
            certificate_verified=True,
            session_reused=False,
            peer_signature_scheme=signature,
            certificate=leaf,
        )
    )


def parse_native_authentication_output(
    output,
    requested_group,
    *,
    expected_anchor_fingerprint,
):

    require(
        type(output) is bytes
        and 1 <= len(output) <= MAX_OUTPUT_BYTES,
        "INVALID_NATIVE_OUTPUT_SIZE",
    )

    try:

        evidence = json.loads(
            output.decode("utf-8", errors="strict"),
            object_pairs_hook=reject_duplicate_fields,
            parse_constant=reject_json_constant,
        )

    except AuthenticationExecutionError:
        raise

    except (
        UnicodeError,
        ValueError,
        RecursionError,
    ):

        raise AuthenticationExecutionError(
            "INVALID_NATIVE_JSON"
        ) from None

    assessment = validate_native_evidence(
        evidence,
        requested_group,
        expected_anchor_fingerprint=(
            expected_anchor_fingerprint
        ),
    )

    return {
        "native_evidence": evidence,
        "authentication_assessment": (
            assessment.to_dict()
        ),
        "evidence_validation": "PASSED",
    }


def validate_native_binary():

    try:

        information = NATIVE_BINARY.lstat()

        require(
            stat.S_ISREG(information.st_mode)
            and os.access(NATIVE_BINARY, os.X_OK),
            "INVALID_NATIVE_EXECUTABLE",
        )

        return NATIVE_BINARY.resolve(strict=True)

    except (OSError, RuntimeError):

        raise AuthenticationExecutionError(
            "NATIVE_EXECUTABLE_UNAVAILABLE"
        ) from None


def validate_ca_path(value):

    require(
        isinstance(value, (str, Path)),
        "INVALID_CA_PATH",
    )

    raw = str(value)

    require(
        1 <= len(raw) <= 4096
        and all(
            ord(char) >= 32
            and ord(char) != 127
            for char in raw
        ),
        "INVALID_CA_PATH",
    )

    path = Path(raw)

    require(
        path.is_absolute(),
        "INVALID_CA_PATH",
    )

    try:

        information = path.lstat()

    except (OSError, ValueError):

        raise AuthenticationExecutionError(
            "CA_FILE_UNAVAILABLE"
        ) from None

    require(
        stat.S_ISREG(information.st_mode),
        "INVALID_CA_FILE_TYPE",
    )

    require(
        1 <= information.st_size
        <= MAX_CERTIFICATE_BYTES,
        "INVALID_CA_FILE_SIZE",
    )

    return path


def execute_native_authentication(
    port,
    ca_path,
    requested_group,
):

    validate_integer(port, 1024, 65535)

    require(
        type(requested_group) is str
        and requested_group in APPROVED_GROUPS,
        "GROUP_NOT_APPROVED",
    )

    native_binary = validate_native_binary()

    certificate_path = validate_ca_path(ca_path)

    # Obtain the expected trust anchor fingerprint
    # independently of the TLS probe's JSON report.

    from app.services.tls_certificate_executor import (
        CertificateExecutionError,
        extract_certificate_metadata,
    )

    try:

        anchor = extract_certificate_metadata(
            certificate_path
        ).certificate

    except CertificateExecutionError:

        raise AuthenticationExecutionError(
            "TRUST_ANCHOR_EXTRACTION_FAILED"
        ) from None

    command = (
        str(native_binary),
        str(port),
        str(certificate_path),
        requested_group,
    )

    try:

        result = run_bounded_process(
            command,
            timeout=NATIVE_TIMEOUT_SECONDS,
            max_output_bytes=MAX_OUTPUT_BYTES,
        )

    except ProcessTimeoutError:

        raise AuthenticationExecutionError(
            "NATIVE_AUTHENTICATION_TIMEOUT"
        ) from None

    except ProcessOutputLimitError:

        raise AuthenticationExecutionError(
            "NATIVE_AUTHENTICATION_OUTPUT_LIMIT"
        ) from None

    except ProcessExecutionError:

        raise AuthenticationExecutionError(
            "NATIVE_AUTHENTICATION_EXECUTION_FAILED"
        ) from None

    if result.returncode != 0:

        # Never return partial native JSON
        # or arbitrary diagnostic output.

        if (
            result.stderr
            == b"CERTIFICATE_VERIFICATION_FAILED\n"
        ):

            raise AuthenticationExecutionError(
                "CERTIFICATE_VERIFICATION_FAILED"
            )

        raise AuthenticationExecutionError(
            "NATIVE_AUTHENTICATION_FAILED"
        )

    require(
        result.stderr == b"",
        "UNEXPECTED_NATIVE_DIAGNOSTICS",
    )

    duration = result.duration_seconds

    require(
        type(duration) in (int, float)
        and 0 <= duration <= 15
        and math.isfinite(duration),
        "INVALID_NATIVE_DURATION",
    )

    report = parse_native_authentication_output(
        result.stdout,
        requested_group,
        expected_anchor_fingerprint=(
            anchor.sha256_fingerprint
        ),
    )

    report["duration_seconds"] = duration

    report["native_output_bytes"] = len(
        result.stdout
    )

    return report
