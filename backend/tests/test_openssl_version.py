from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from app.services.openssl_version import (
    OpenSSLVersionError,
    parse_openssl_version,
    detect_openssl_version,
)

from app.services.openssl_executor import (
    OpenSSLExecutionError,
    OpenSSLOperation,
    OpenSSLResult,
)


CURRENT_VERSION = (
    "OpenSSL 3.6.2 7 Apr 2026 "
    "(Library: OpenSSL 3.6.2 7 Apr 2026)"
)


# 1. Supported version formats - 8 tests

@pytest.mark.parametrize(
    "output,expected,version_tuple",
    [
        (
            CURRENT_VERSION,
            "3.6.2",
            (3, 6, 2),
        ),
        (
            "OpenSSL 3.5.0 8 Apr 2025",
            "3.5.0",
            (3, 5, 0),
        ),
        (
            "OpenSSL 3.0.16 11 Feb 2025",
            "3.0.16",
            (3, 0, 16),
        ),
        (
            "OpenSSL 1.1.1w 11 Sep 2023",
            "1.1.1w",
            (1, 1, 1),
        ),
        (
            "OpenSSL 4.1.1 1 Dec 2026",
            "4.1.1",
            (4, 1, 1),
        ),
        (
            "OpenSSL 3.7.0-alpha1 1 Jan 2026",
            "3.7.0-alpha1",
            (3, 7, 0),
        ),
        (
            "OpenSSL 3.7.0-beta1 1 Jan 2026",
            "3.7.0-beta1",
            (3, 7, 0),
        ),
        (
            "OpenSSL 3.6.2  7 Apr 2026",
            "3.6.2",
            (3, 6, 2),
        ),
    ],
)
def test_supported_versions(
    output,
    expected,
    version_tuple,
):

    result = parse_openssl_version(output)

    assert result.product == "OpenSSL"

    assert result.version == expected

    assert result.version_tuple == version_tuple


# 2. Library version matching - 4 tests

def test_matching_library_version():

    result = parse_openssl_version(
        CURRENT_VERSION
    )

    assert result.library_version == "3.6.2"

    assert result.library_version_matches is True


def test_mismatched_library_version():

    result = parse_openssl_version(
        "OpenSSL 3.6.2 7 Apr 2026 "
        "(Library: OpenSSL 3.6.1 1 Jan 2026)"
    )

    assert result.library_version == "3.6.1"

    assert result.library_version_matches is False


def test_missing_library_version():

    result = parse_openssl_version(
        "OpenSSL 3.6.2 7 Apr 2026"
    )

    assert result.library_version is None

    assert result.library_version_matches is None


def test_library_suffix_mismatch():

    result = parse_openssl_version(
        "OpenSSL 3.7.0-alpha1 1 Jan 2026 "
        "(Library: OpenSSL 3.7.0-beta1 1 Jan 2026)"
    )

    assert result.library_version_matches is False


# 3. Invalid version output - 10 tests

@pytest.mark.parametrize(
    "output",
    [
        "",
        None,
        "LibreSSL 3.3.6",
        "BoringSSL",
        "OpenSSL",
        "OpenSSL invalid",
        "OpenSSL 3.6.2",
        "OpenSSL 3.6.2 31 Feb 2026",
        "OpenSSL 3.6.2 7 Apr 2026\nunexpected",
        "OpenSSL 3.6.2 7 Apr 2026 (Library: invalid",
    ],
)
def test_invalid_version_output(output):

    with pytest.raises(OpenSSLVersionError):

        parse_openssl_version(output)


# 4. Metadata and security - 5 tests

def test_release_date_normalization():

    result = parse_openssl_version(
        CURRENT_VERSION
    )

    assert result.release_date == "2026-04-07"


def test_prerelease_detection():

    result = parse_openssl_version(
        "OpenSSL 3.7.0-alpha1 1 Jan 2026"
    )

    assert result.is_prerelease is True


def test_stable_release_detection():

    result = parse_openssl_version(
        CURRENT_VERSION
    )

    assert result.is_prerelease is False


def test_excessive_output():

    with pytest.raises(OpenSSLVersionError):

        parse_openssl_version("A" * 513)


def test_version_info_immutable():

    result = parse_openssl_version(
        CURRENT_VERSION
    )

    with pytest.raises(FrozenInstanceError):

        result.version = "modified"


# 5. Executor integration - 3 tests

def test_detect_version():

    with patch(
        "app.services.openssl_version.execute_openssl",
        return_value=OpenSSLResult(
            operation=OpenSSLOperation.VERSION,
            output=CURRENT_VERSION,
        ),
    ) as mocked:

        result = detect_openssl_version()

        assert result.version == "3.6.2"

        mocked.assert_called_once_with(
            OpenSSLOperation.VERSION,
            binary=None,
        )


def test_custom_binary_forwarded():

    binary = "/trusted/bin/openssl"

    with patch(
        "app.services.openssl_version.execute_openssl",
        return_value=OpenSSLResult(
            operation=OpenSSLOperation.VERSION,
            output=CURRENT_VERSION,
        ),
    ) as mocked:

        detect_openssl_version(binary=binary)

        mocked.assert_called_once_with(
            OpenSSLOperation.VERSION,
            binary=binary,
        )


def test_executor_failure_propagates():

    with patch(
        "app.services.openssl_version.execute_openssl",
        side_effect=OpenSSLExecutionError(
            "OpenSSL execution failed."
        ),
    ):

        with pytest.raises(OpenSSLExecutionError):

            detect_openssl_version()
