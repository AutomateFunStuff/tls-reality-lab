import subprocess

from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from app.services.openssl_executor import (
    OpenSSLOperation,
    OpenSSLExecutionError,
    OpenSSLResult,
    MAX_OUTPUT_BYTES,
    validate_openssl_binary,
    build_execution_environment,
    build_openssl_command,
    execute_openssl,
)


MODULE = "app.services.openssl_executor"

BINARY = "/trusted/bin/openssl"


@pytest.fixture
def trusted_binary():

    with patch(
        f"{MODULE}.validate_openssl_binary",
        return_value=BINARY,
    ) as mocked:

        yield mocked


def completed_process(
    output=b"OpenSSL 3.6.2",
    returncode=0,
):

    return subprocess.CompletedProcess(

        args=[BINARY],

        returncode=returncode,

        stdout=output,

    )


# ==========================================
# 1. Approved Commands - 6 tests
# ==========================================

@pytest.mark.parametrize(
    "operation,expected",
    [
        (
            OpenSSLOperation.VERSION,
            ("version",),
        ),
        (
            OpenSSLOperation.TLS_GROUPS,
            ("list", "-tls-groups"),
        ),
        (
            OpenSSLOperation.TLS_CIPHERS,
            ("ciphers", "-s", "-v", "ALL"),
        ),
        (
            OpenSSLOperation.KEM_ALGORITHMS,
            ("list", "-kem-algorithms"),
        ),
        (
            OpenSSLOperation.SIGNATURE_ALGORITHMS,
            ("list", "-signature-algorithms"),
        ),
        (
            OpenSSLOperation.TLS_SIGNATURE_ALGORITHMS,
            ("list", "-tls-signature-algorithms"),
        ),
    ],
)
def test_approved_commands(
    trusted_binary,
    operation,
    expected,
):

    command = build_openssl_command(
        operation,
        binary=BINARY,
    )

    assert command == (BINARY, *expected)


# ==========================================
# 2. Unapproved Operations - 6 tests
# ==========================================

@pytest.mark.parametrize(
    "operation",
    [
        "genpkey",
        "enc",
        "s_client",
        "version",
        "version; echo unsafe",
        None,
    ],
)
def test_unapproved_operations(
    trusted_binary,
    operation,
):

    with patch(
        f"{MODULE}.subprocess.run"
    ) as mocked:

        with pytest.raises(OpenSSLExecutionError):

            execute_openssl(operation)

        mocked.assert_not_called()


# ==========================================
# 3. Binary Validation - 6 tests
# ==========================================

@pytest.mark.parametrize(
    "binary",
    [
        "",
        "openssl",
        "./openssl",
        None,
        "/invalid\x00path",
    ],
)
def test_invalid_binary(binary):

    with pytest.raises(OpenSSLExecutionError):

        validate_openssl_binary(binary)


def test_missing_binary(tmp_path):

    with pytest.raises(OpenSSLExecutionError):

        validate_openssl_binary(
            str(tmp_path / "missing-openssl")
        )


# ==========================================
# 4. Execution Security - 5 tests
# ==========================================

def test_shell_disabled(trusted_binary):

    with patch(
        f"{MODULE}.subprocess.run",
        return_value=completed_process(),
    ) as mocked:

        execute_openssl(
            OpenSSLOperation.VERSION
        )

        assert mocked.call_args.kwargs[
            "shell"
        ] is False


def test_standard_input_disabled(trusted_binary):

    with patch(
        f"{MODULE}.subprocess.run",
        return_value=completed_process(),
    ) as mocked:

        execute_openssl(
            OpenSSLOperation.VERSION
        )

        assert mocked.call_args.kwargs[
            "stdin"
        ] == subprocess.DEVNULL


def test_standard_error_discarded(trusted_binary):

    with patch(
        f"{MODULE}.subprocess.run",
        return_value=completed_process(),
    ) as mocked:

        execute_openssl(
            OpenSSLOperation.VERSION
        )

        assert mocked.call_args.kwargs[
            "stderr"
        ] == subprocess.DEVNULL


def test_execution_timeout(trusted_binary):

    with patch(
        f"{MODULE}.subprocess.run",
        return_value=completed_process(),
    ) as mocked:

        execute_openssl(
            OpenSSLOperation.VERSION
        )

        assert mocked.call_args.kwargs[
            "timeout"
        ] == 5


def test_sensitive_environment_not_inherited(
    monkeypatch,
):

    monkeypatch.setenv(
        "SSLKEYLOGFILE",
        "/unused/test-path",
    )

    monkeypatch.setenv(
        "OPENSSL_MODULES",
        "/unused/modules",
    )

    monkeypatch.setenv(
        "HTTPS_PROXY",
        "http://unused.example",
    )

    environment = build_execution_environment()

    assert "SSLKEYLOGFILE" not in environment

    assert "OPENSSL_MODULES" not in environment

    assert "HTTPS_PROXY" not in environment

    assert environment["LANG"] == "C"


# ==========================================
# 5. Execution Results - 7 tests
# ==========================================

def test_successful_execution(trusted_binary):

    with patch(
        f"{MODULE}.subprocess.run",
        return_value=completed_process(
            b"OpenSSL 3.6.2\n"
        ),
    ):

        result = execute_openssl(
            OpenSSLOperation.VERSION
        )

        assert result.output == "OpenSSL 3.6.2"

        assert result.operation == (
            OpenSSLOperation.VERSION
        )


def test_nonzero_exit(trusted_binary):

    with patch(
        f"{MODULE}.subprocess.run",
        return_value=completed_process(
            returncode=1
        ),
    ):

        with pytest.raises(OpenSSLExecutionError):

            execute_openssl(
                OpenSSLOperation.VERSION
            )


def test_timeout_failure(trusted_binary):

    with patch(
        f"{MODULE}.subprocess.run",
        side_effect=subprocess.TimeoutExpired(
            cmd=BINARY,
            timeout=5,
        ),
    ):

        with pytest.raises(
            OpenSSLExecutionError,
            match="timed out",
        ):

            execute_openssl(
                OpenSSLOperation.VERSION
            )


def test_os_execution_failure(trusted_binary):

    with patch(
        f"{MODULE}.subprocess.run",
        side_effect=OSError(
            "Internal execution failure"
        ),
    ):

        with pytest.raises(
            OpenSSLExecutionError,
            match="execution failed",
        ):

            execute_openssl(
                OpenSSLOperation.VERSION
            )


def test_excessive_output(trusted_binary):

    with patch(
        f"{MODULE}.subprocess.run",
        return_value=completed_process(
            b"A" * (MAX_OUTPUT_BYTES + 1)
        ),
    ):

        with pytest.raises(
            OpenSSLExecutionError,
            match="exceeds allowed size",
        ):

            execute_openssl(
                OpenSSLOperation.VERSION
            )


def test_empty_output(trusted_binary):

    with patch(
        f"{MODULE}.subprocess.run",
        return_value=completed_process(
            b" \n"
        ),
    ):

        with pytest.raises(
            OpenSSLExecutionError,
            match="no capability data",
        ):

            execute_openssl(
                OpenSSLOperation.VERSION
            )


def test_result_immutable():

    result = OpenSSLResult(
        operation=OpenSSLOperation.VERSION,
        output="OpenSSL 3.6.2",
    )

    with pytest.raises(FrozenInstanceError):

        result.output = "Modified"
