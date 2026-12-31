import sys

from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from app.security.destination_pinning import (
    PinnedDestination,
)

from app.services.bounded_process import (
    BoundedProcessResult,
    ProcessExecutionError,
    ProcessTimeoutError,
    ProcessOutputLimitError,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeError,
    validate_ca_bundle,
    validate_probe_destination,
    build_tls_probe_command,
    execute_tls_probe,
)


MODULE = "app.services.tls_probe_executor"


@pytest.fixture
def destination():

    return PinnedDestination(
        hostname="www.example.com",
        ip_address="8.8.8.8",
    )


@pytest.fixture
def ca_bundle(tmp_path):

    path = tmp_path / "cert.pem"

    # Path-validation fixture only.
    # No actual TLS execution uses this file.
    path.write_text("test CA bundle")

    return str(path)


@pytest.fixture
def command(destination, ca_bundle):

    return build_tls_probe_command(
        destination,
        TLSProtocol.TLS13,
        binary=sys.executable,
        ca_bundle=ca_bundle,
    )


# ==========================================
# 1. Protocol selection - 5 tests
# ==========================================

@pytest.mark.parametrize(
    "protocol, expected",
    [
        (TLSProtocol.TLS12, "-tls1_2"),
        (TLSProtocol.TLS13, "-tls1_3"),
    ],
)
def test_protocol_flag(
    destination,
    ca_bundle,
    protocol,
    expected,
):

    command = build_tls_probe_command(
        destination,
        protocol,
        binary=sys.executable,
        ca_bundle=ca_bundle,
    )

    assert expected in command

    assert sum(
        flag in command
        for flag in ("-tls1_2", "-tls1_3")
    ) == 1


@pytest.mark.parametrize(
    "protocol",
    ["TLSv1.0", "TLSv1.3", None],
)
def test_invalid_protocol(
    destination,
    ca_bundle,
    protocol,
):

    with pytest.raises(TLSProbeError):

        build_tls_probe_command(
            destination,
            protocol,
            binary=sys.executable,
            ca_bundle=ca_bundle,
        )


# ==========================================
# 2. Destination security - 7 tests
# ==========================================

def test_pinned_ip(command):

    index = command.index("-connect")

    assert command[index + 1] == "8.8.8.8:443"


def test_sni_hostname(command):

    index = command.index("-servername")

    assert command[index + 1] == "www.example.com"


def test_certificate_hostname(command):

    index = command.index("-verify_hostname")

    assert command[index + 1] == "www.example.com"


def test_ipv6_destination(ca_bundle):

    destination = PinnedDestination(
        hostname="www.example.com",
        ip_address="2606:4700:4700::1111",
    )

    command = build_tls_probe_command(
        destination,
        TLSProtocol.TLS13,
        binary=sys.executable,
        ca_bundle=ca_bundle,
    )

    index = command.index("-connect")

    assert command[index + 1] == (
        "[2606:4700:4700::1111]:443"
    )


def test_unpinned_destination():

    with pytest.raises(TLSProbeError):

        validate_probe_destination(
            "www.example.com"
        )


def test_float_port():

    destination = PinnedDestination(
        hostname="www.example.com",
        ip_address="8.8.8.8",
        port=443.0,
    )

    with pytest.raises(TLSProbeError):

        validate_probe_destination(destination)


def test_modified_private_ip(destination):

    object.__setattr__(
        destination,
        "ip_address",
        "127.0.0.1",
    )

    with pytest.raises(TLSProbeError):

        validate_probe_destination(destination)


# ==========================================
# 3. CA bundle policy - 8 tests
# ==========================================

def test_valid_ca_bundle(ca_bundle):

    assert validate_ca_bundle(ca_bundle) == ca_bundle


@pytest.mark.parametrize(
    "path",
    [
        "",
        None,
        "relative/cert.pem",
        "/nonexistent/tls-lab/cert.pem",
        "/tmp/cert\x00.pem",
    ],
)
def test_invalid_ca_bundle(path):

    with pytest.raises(TLSProbeError):

        validate_ca_bundle(path)


def test_directory_ca_bundle(tmp_path):

    with pytest.raises(TLSProbeError):

        validate_ca_bundle(str(tmp_path))


def test_empty_ca_bundle(tmp_path):

    path = tmp_path / "empty.pem"

    path.touch()

    with pytest.raises(TLSProbeError):

        validate_ca_bundle(str(path))


# ==========================================
# 4. Command restrictions - 10 tests
# ==========================================

@pytest.mark.parametrize(
    "flag",
    [
        "-brief",
        "-no-interactive",
        "-no_ign_eof",
        "-no_ticket",
        "-verify_return_error",
        "-no-CApath",
        "-no-CAstore",
    ],
)
def test_required_flag(command, flag):

    assert flag in command


def test_explicit_ca_bundle(command, ca_bundle):

    index = command.index("-CAfile")

    assert command[index + 1] == ca_bundle


def test_prohibited_flags(command):

    prohibited = {
        "-keylogfile",
        "-sess_out",
        "-sess_in",
        "-debug",
        "-msg",
        "-trace",
        "-prexit",
        "-reconnect",
        "-proxy",
        "-starttls",
        "-cert",
        "-key",
        "-psk",
        "-early_data",
    }

    assert not prohibited.intersection(command)


def test_fixed_openssl_operation(command):

    assert command[1] == "s_client"

    assert isinstance(command, tuple)


# ==========================================
# 5. Execution outcomes - 6 tests
# ==========================================

@pytest.mark.parametrize(
    "returncode, expected",
    [
        (0, TLSProbeStatus.COMPLETED),
        (1, TLSProbeStatus.NONZERO_EXIT),
    ],
)
def test_execution_result(
    destination,
    ca_bundle,
    returncode,
    expected,
):

    process_result = BoundedProcessResult(
        returncode=returncode,
        stdout=b"",
        stderr=b"test diagnostic",
        duration_seconds=0.25,
    )

    with patch(
        f"{MODULE}.run_bounded_process",
        return_value=process_result,
    ):

        result = execute_tls_probe(
            destination,
            TLSProtocol.TLS13,
            binary=sys.executable,
            ca_bundle=ca_bundle,
        )

    assert result.status is expected

    assert result.returncode == returncode

    assert result.duration_seconds == 0.25


@pytest.mark.parametrize(
    "error, expected",
    [
        (
            ProcessTimeoutError,
            TLSProbeStatus.TIMEOUT,
        ),
        (
            ProcessOutputLimitError,
            TLSProbeStatus.OUTPUT_LIMIT,
        ),
        (
            ProcessExecutionError,
            TLSProbeStatus.EXECUTION_FAILED,
        ),
    ],
)
def test_execution_error(
    destination,
    ca_bundle,
    error,
    expected,
):

    with patch(
        f"{MODULE}.run_bounded_process",
        side_effect=error("internal diagnostic"),
    ):

        result = execute_tls_probe(
            destination,
            TLSProtocol.TLS13,
            binary=sys.executable,
            ca_bundle=ca_bundle,
        )

    assert result.status is expected

    assert result.diagnostic_output == b""

    assert result.returncode is None


def test_execution_limits(
    destination,
    ca_bundle,
):

    with patch(
        f"{MODULE}.run_bounded_process",
        return_value=BoundedProcessResult(
            returncode=0,
            stdout=b"",
            stderr=b"",
            duration_seconds=0.1,
        ),
    ) as mocked:

        execute_tls_probe(
            destination,
            TLSProtocol.TLS13,
            binary=sys.executable,
            ca_bundle=ca_bundle,
        )

    mocked.assert_called_once()

    assert mocked.call_args.kwargs["timeout"] == 10

    assert (
        mocked.call_args.kwargs["max_output_bytes"]
        == 65536
    )


# ==========================================
# 6. Privacy and configuration - 4 tests
# ==========================================

def test_stdout_not_propagated(
    destination,
    ca_bundle,
):

    with patch(
        f"{MODULE}.run_bounded_process",
        return_value=BoundedProcessResult(
            returncode=0,
            stdout=b"peer application data",
            stderr=b"handshake diagnostic",
            duration_seconds=0.1,
        ),
    ):

        result = execute_tls_probe(
            destination,
            TLSProtocol.TLS13,
            binary=sys.executable,
            ca_bundle=ca_bundle,
        )

    assert result.diagnostic_output == (
        b"handshake diagnostic"
    )

    assert result.output_bytes == 20


def test_diagnostics_hidden_from_repr(
    destination,
    ca_bundle,
):

    with patch(
        f"{MODULE}.run_bounded_process",
        return_value=BoundedProcessResult(
            returncode=0,
            stdout=b"",
            stderr=b"private-diagnostic",
            duration_seconds=0.1,
        ),
    ):

        result = execute_tls_probe(
            destination,
            TLSProtocol.TLS13,
            binary=sys.executable,
            ca_bundle=ca_bundle,
        )

    assert "private-diagnostic" not in repr(result)

    with pytest.raises(FrozenInstanceError):

        result.returncode = 99


def test_invalid_binary(
    destination,
    ca_bundle,
):

    with pytest.raises(TLSProbeError):

        build_tls_probe_command(
            destination,
            TLSProtocol.TLS13,
            binary="/nonexistent/openssl",
            ca_bundle=ca_bundle,
        )


def test_environment_ca_bundle(
    destination,
    ca_bundle,
    monkeypatch,
):

    monkeypatch.setenv(
        "TLS_LAB_CA_BUNDLE",
        ca_bundle,
    )

    command = build_tls_probe_command(
        destination,
        TLSProtocol.TLS13,
        binary=sys.executable,
    )

    index = command.index("-CAfile")

    assert command[index + 1] == ca_bundle
