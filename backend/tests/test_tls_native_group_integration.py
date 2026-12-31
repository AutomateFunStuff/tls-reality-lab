import json
import math
import os
import tempfile

from pathlib import Path

import pytest

from app.core.config import settings

from app.services.openssl_executor import (
    validate_openssl_binary,
)

from app.services.bounded_process import (
    run_bounded_process,
)

from app.services.tls_group_policy import (
    APPROVED_CLASSICAL_GROUPS,
)

from app.services.tls_group_intelligence import (
    normalize_group_name,
)

from tests.local_tls_runtime import (
    create_test_certificate,
)

from tests.local_native_group_runtime import (
    NATIVE_BINARY,
    run_native_scenario,
)


GROUP_NAMES = tuple(
    group.name
    for group in APPROVED_CLASSICAL_GROUPS
)


# ==========================================
# 1. Native Runtime Fixture
# ==========================================

@pytest.fixture(scope="module")
def native_binary():

    assert NATIVE_BINARY.is_file(), (
        "Native TLS helper is missing. "
        "Compile tests/native/tls_metadata_probe.c "
        "before running integration tests."
    )

    binary = NATIVE_BINARY.resolve(strict=True)

    assert os.access(binary, os.X_OK)

    return binary


@pytest.fixture(scope="module")
def native_results(native_binary):

    openssl_binary = validate_openssl_binary(
        settings.openssl_binary
    )

    with tempfile.TemporaryDirectory(
        prefix="tls-native-integration-"
    ) as directory:

        temporary_path = Path(directory)

        certificate, private_key = (
            create_test_certificate(
                openssl_binary,
                temporary_path,
            )
        )

        results = {}

        for name in GROUP_NAMES:

            results[name] = run_native_scenario(
                openssl_binary,
                native_binary,
                certificate,
                private_key,
                name,
                name,
            )

        results["INCOMPATIBLE_GROUP"] = (
            run_native_scenario(
                openssl_binary,
                native_binary,
                certificate,
                private_key,
                "X25519",
                "ffdhe2048",
            )
        )

    assert not temporary_path.exists()

    return results


# ==========================================
# 2. Exact Native Group Negotiation
# 7 tests
# ==========================================

@pytest.mark.parametrize("name", GROUP_NAMES)
def test_native_group_negotiation(
    native_results,
    name,
):

    result = native_results[name]

    assert result["returncode"] == 0

    assert result["outcome"] == "NEGOTIATED"

    assert result["negotiation_confirmed"] is True

    assert result["normalized_group"] == name

    assert result["server_group"] == name

    assert result["client_group"] == name


# ==========================================
# 3. Verified TLS Metadata
# 7 tests
# ==========================================

@pytest.mark.parametrize("name", GROUP_NAMES)
def test_verified_tls_metadata(
    native_results,
    name,
):

    metadata = native_results[name][
        "native_metadata"
    ]

    assert metadata["source"] == (
        "NATIVE_OPENSSL_API"
    )

    assert metadata["network_scope"] == (
        "LOOPBACK_ONLY"
    )

    assert metadata["requested_group"] == name

    assert metadata["negotiated_protocol"] == (
        "TLSv1.3"
    )

    assert metadata["certificate_verification"] == (
        "VERIFIED"
    )

    assert metadata["negotiated_cipher"] in {
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
    }


# ==========================================
# 4. Independent API Field Agreement
# 7 tests
# ==========================================

@pytest.mark.parametrize("name", GROUP_NAMES)
def test_native_group_api_agreement(
    native_results,
    name,
):

    result = native_results[name]

    metadata = result["native_metadata"]

    direct = normalize_group_name(
        metadata["negotiated_group"]
    )

    alternative = normalize_group_name(
        metadata["alternative_group_name"]
    )

    assert direct == name

    assert alternative == name

    assert direct == alternative

    assert result[
        "conflicting_group_evidence"
    ] is False


# ==========================================
# 5. Native Group Identifier Integrity
# 7 tests
# ==========================================

@pytest.mark.parametrize("name", GROUP_NAMES)
def test_native_group_identifier(
    native_results,
    name,
):

    identifier = native_results[name][
        "native_metadata"
    ]["negotiated_group_id"]

    assert type(identifier) is int

    assert 0 < identifier <= 2147483647

    # Do not hardcode OpenSSL identifiers.
    # They are not TLS wire identifiers.


# ==========================================
# 6. FFDHE Exact Evidence
# 2 tests
# ==========================================

@pytest.mark.parametrize(
    "name",
    ["ffdhe2048", "ffdhe3072"],
)
def test_ffdhe_exact_named_evidence(
    native_results,
    name,
):

    metadata = native_results[name][
        "native_metadata"
    ]

    assert metadata["negotiated_group"] == name

    assert metadata["alternative_group_name"] == name

    assert metadata["negotiated_group"] != "DH"

    assert native_results[name][
        "negotiation_confirmed"
    ] is True


# ==========================================
# 7. Incompatible Group Handling
# 1 test
# ==========================================

def test_incompatible_group(native_results):

    result = native_results[
        "INCOMPATIBLE_GROUP"
    ]

    assert result["returncode"] != 0

    assert result["negotiation_confirmed"] is False

    assert result["outcome"] == (
        "HANDSHAKE_NOT_CONFIRMED"
    )

    assert result["server_group"] != (
        result["client_group"]
    )

    assert "native_metadata" not in result


# ==========================================
# 8. Native Input Restrictions
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "arguments, expected_error",
    [
        (
            (),
            "INVALID_ARGUMENT_COUNT",
        ),
        (
            ("443", "/unused.pem", "X25519"),
            "INVALID_PORT",
        ),
        (
            ("65536", "/unused.pem", "X25519"),
            "INVALID_PORT",
        ),
        (
            ("127.0.0.1", "/unused.pem", "X25519"),
            "INVALID_PORT",
        ),
        (
            ("8443", "/unused.pem", "X25519MLKEM768"),
            "GROUP_NOT_APPROVED",
        ),
        (
            ("8443", "relative.pem", "X25519"),
            "INVALID_CA_PATH",
        ),
    ],
)
def test_native_input_restrictions(
    native_binary,
    arguments,
    expected_error,
):

    result = run_bounded_process(
        (
            str(native_binary),
            *arguments,
        ),
        timeout=3,
        max_output_bytes=4096,
    )

    assert result.returncode == 2

    assert result.stdout == b""

    assert result.stderr.decode(
        "utf-8"
    ).strip() == expected_error


# ==========================================
# 9. Report Integrity and Privacy
# 3 tests
# ==========================================

def test_native_report_integrity(native_results):

    assert len(native_results) == 8

    assert sum(
        result["negotiation_confirmed"]
        for result in native_results.values()
    ) == 7

    identifiers = {
        native_results[name]["native_metadata"][
            "negotiated_group_id"
        ]
        for name in GROUP_NAMES
    }

    assert len(identifiers) == 7

    for name in GROUP_NAMES:

        duration = native_results[name][
            "duration_seconds"
        ]

        assert math.isfinite(duration)

        assert duration > 0


def test_native_report_serialization(
    native_results,
):

    serialized = json.dumps(
        native_results,
        allow_nan=False,
    )

    assert json.loads(serialized) == native_results

    expected_metadata_fields = {
        "source",
        "network_scope",
        "requested_group",
        "negotiated_protocol",
        "negotiated_cipher",
        "negotiated_group_id",
        "negotiated_group",
        "alternative_group_name",
        "certificate_verification",
    }

    for name in GROUP_NAMES:

        metadata = native_results[name][
            "native_metadata"
        ]

        assert set(metadata) == (
            expected_metadata_fields
        )


def test_native_report_privacy(native_results):

    serialized = json.dumps(native_results)

    forbidden = (
        "CLIENT_RANDOM",
        "TRAFFIC_SECRET",
        "Master-Key",
        "Resumption PSK",
        "BEGIN PRIVATE KEY",
        "BEGIN CERTIFICATE",
        "diagnostic_output",
        "session_ticket",
        "keylog",
        "server-key.pem",
        "server-cert.pem",
        "stdout",
        "stderr",
    )

    for marker in forbidden:

        assert marker not in serialized
