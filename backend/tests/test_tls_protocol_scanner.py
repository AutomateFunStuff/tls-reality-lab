import json

from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from app.security.destination_pinning import (
    PinnedDestination,
)

from app.security.url_validator import (
    URLValidationError,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
    TLSProbeStatus,
    TLSProbeResult,
    TLSProbeError,
)

from app.services.tls_probe_parser import (
    HandshakeOutcome,
)

from app.services.tls_protocol_scanner import (
    scan_tls_protocols,
)


MODULE = "app.services.tls_protocol_scanner"

URL = "https://www.example.com"


@pytest.fixture
def destination():

    return PinnedDestination(
        hostname="www.example.com",
        ip_address="8.8.8.8",
    )


def make_probe(protocol, outcome="NEGOTIATED"):

    if outcome == "NEGOTIATED":

        cipher = (
            "TLS_AES_256_GCM_SHA384"
            if protocol is TLSProtocol.TLS13
            else "ECDHE-RSA-AES256-GCM-SHA384"
        )

        output = (
            "CONNECTION ESTABLISHED\n"
            f"Protocol version: {protocol.value}\n"
            f"Ciphersuite: {cipher}\n"
            "Verification: OK\n"
        )

        return TLSProbeResult(
            protocol=protocol,
            status=TLSProbeStatus.COMPLETED,
            returncode=0,
            duration_seconds=0.1,
            diagnostic_output=output.encode(),
        )

    failures = {
        "PROTOCOL_REJECTED":
            b"tlsv1 alert protocol version",
        "CERTIFICATE_ERROR":
            b"certificate verify failed",
        "CONNECTION_ERROR":
            b"Connection refused",
        "INCONCLUSIVE":
            b"handshake failure",
    }

    execution_errors = {
        "TIMEOUT": TLSProbeStatus.TIMEOUT,
        "OUTPUT_LIMIT": TLSProbeStatus.OUTPUT_LIMIT,
        "EXECUTION_FAILED": TLSProbeStatus.EXECUTION_FAILED,
    }

    if outcome in execution_errors:

        return TLSProbeResult(
            protocol=protocol,
            status=execution_errors[outcome],
        )

    return TLSProbeResult(
        protocol=protocol,
        status=TLSProbeStatus.NONZERO_EXIT,
        returncode=1,
        diagnostic_output=failures[outcome],
    )


def run_mock_scan(
    destination,
    tls12="NEGOTIATED",
    tls13="NEGOTIATED",
):

    with patch(
        f"{MODULE}.prepare_destination",
        return_value=destination,
    ), patch(
        f"{MODULE}.execute_tls_probe",
        side_effect=[
            make_probe(TLSProtocol.TLS12, tls12),
            make_probe(TLSProtocol.TLS13, tls13),
        ],
    ):

        return scan_tls_protocols(URL)


# ==========================================
# 1. Successful report - 8 tests
# ==========================================

@pytest.mark.parametrize(
    "field, expected",
    [
        ("hostname", "www.example.com"),
        ("ip_address", "8.8.8.8"),
        ("address_family", "IPv4"),
        ("port", 443),
        ("status", "COMPLETE"),
        ("tls12_negotiated", True),
        ("tls13_negotiated", True),
        (
            "negotiated_protocols",
            ("TLSv1.2", "TLSv1.3"),
        ),
    ],
)
def test_successful_report(
    destination,
    field,
    expected,
):

    report = run_mock_scan(destination)

    assert getattr(report, field) == expected


# ==========================================
# 2. Scan status classification - 10 tests
# ==========================================

@pytest.mark.parametrize(
    "tls12, tls13, expected",
    [
        (
            "NEGOTIATED",
            "NEGOTIATED",
            "COMPLETE",
        ),
        (
            "PROTOCOL_REJECTED",
            "NEGOTIATED",
            "COMPLETE",
        ),
        (
            "NEGOTIATED",
            "PROTOCOL_REJECTED",
            "COMPLETE",
        ),
        (
            "PROTOCOL_REJECTED",
            "PROTOCOL_REJECTED",
            "COMPLETE",
        ),
        (
            "TIMEOUT",
            "NEGOTIATED",
            "PARTIAL",
        ),
        (
            "CERTIFICATE_ERROR",
            "NEGOTIATED",
            "PARTIAL",
        ),
        (
            "NEGOTIATED",
            "CONNECTION_ERROR",
            "PARTIAL",
        ),
        (
            "TIMEOUT",
            "TIMEOUT",
            "INCONCLUSIVE",
        ),
        (
            "CERTIFICATE_ERROR",
            "CERTIFICATE_ERROR",
            "INCONCLUSIVE",
        ),
        (
            "OUTPUT_LIMIT",
            "EXECUTION_FAILED",
            "INCONCLUSIVE",
        ),
    ],
)
def test_scan_status(
    destination,
    tls12,
    tls13,
    expected,
):

    report = run_mock_scan(
        destination,
        tls12,
        tls13,
    )

    assert report.status == expected


# ==========================================
# 3. Outcome summaries - 6 tests
# ==========================================

def test_rejected_protocol(destination):

    report = run_mock_scan(
        destination,
        "PROTOCOL_REJECTED",
        "NEGOTIATED",
    )

    assert report.rejected_protocols == ("TLSv1.2",)


def test_timeout_not_rejected(destination):

    report = run_mock_scan(
        destination,
        "TIMEOUT",
        "NEGOTIATED",
    )

    assert report.rejected_protocols == ()


def test_inconclusive_protocol(destination):

    report = run_mock_scan(
        destination,
        "NEGOTIATED",
        "CERTIFICATE_ERROR",
    )

    assert report.inconclusive_protocols == ("TLSv1.3",)


def test_tls12_not_confirmed(destination):

    report = run_mock_scan(
        destination,
        "TIMEOUT",
        "NEGOTIATED",
    )

    assert not report.tls12_negotiated


def test_tls13_not_confirmed(destination):

    report = run_mock_scan(
        destination,
        "NEGOTIATED",
        "TIMEOUT",
    )

    assert not report.tls13_negotiated


def test_no_negotiated_protocols(destination):

    report = run_mock_scan(
        destination,
        "PROTOCOL_REJECTED",
        "PROTOCOL_REJECTED",
    )

    assert report.negotiated_protocols == ()


# ==========================================
# 4. Orchestration security - 8 tests
# ==========================================

def test_destination_resolved_once(destination):

    with patch(
        f"{MODULE}.prepare_destination",
        return_value=destination,
    ) as prepare, patch(
        f"{MODULE}.execute_tls_probe",
        side_effect=[
            make_probe(TLSProtocol.TLS12),
            make_probe(TLSProtocol.TLS13),
        ],
    ):

        scan_tls_protocols(URL)

    prepare.assert_called_once()


def test_same_pinned_destination(destination):

    with patch(
        f"{MODULE}.prepare_destination",
        return_value=destination,
    ), patch(
        f"{MODULE}.execute_tls_probe",
        side_effect=[
            make_probe(TLSProtocol.TLS12),
            make_probe(TLSProtocol.TLS13),
        ],
    ) as execute:

        scan_tls_protocols(URL)

    for call in execute.call_args_list:

        assert call.args[0] is destination


def test_protocol_order(destination):

    with patch(
        f"{MODULE}.prepare_destination",
        return_value=destination,
    ), patch(
        f"{MODULE}.execute_tls_probe",
        side_effect=[
            make_probe(TLSProtocol.TLS12),
            make_probe(TLSProtocol.TLS13),
        ],
    ) as execute:

        scan_tls_protocols(URL)

    assert [
        call.args[1]
        for call in execute.call_args_list
    ] == [
        TLSProtocol.TLS12,
        TLSProtocol.TLS13,
    ]


def test_no_automatic_retries(destination):

    with patch(
        f"{MODULE}.prepare_destination",
        return_value=destination,
    ), patch(
        f"{MODULE}.execute_tls_probe",
        side_effect=[
            make_probe(TLSProtocol.TLS12, "TIMEOUT"),
            make_probe(TLSProtocol.TLS13, "TIMEOUT"),
        ],
    ) as execute:

        scan_tls_protocols(URL)

    assert execute.call_count == 2


def test_invalid_url_prevents_execution():

    with patch(
        f"{MODULE}.execute_tls_probe"
    ) as execute:

        with pytest.raises(URLValidationError):

            scan_tls_protocols(
                "http://www.example.com"
            )

    execute.assert_not_called()


def test_configuration_error_propagates(destination):

    with patch(
        f"{MODULE}.prepare_destination",
        return_value=destination,
    ), patch(
        f"{MODULE}.execute_tls_probe",
        side_effect=TLSProbeError(
            "Invalid CA configuration."
        ),
    ):

        with pytest.raises(TLSProbeError):

            scan_tls_protocols(URL)


def test_configuration_forwarded(destination):

    with patch(
        f"{MODULE}.prepare_destination",
        return_value=destination,
    ), patch(
        f"{MODULE}.execute_tls_probe",
        side_effect=[
            make_probe(TLSProtocol.TLS12),
            make_probe(TLSProtocol.TLS13),
        ],
    ) as execute:

        scan_tls_protocols(
            URL,
            binary="/trusted/openssl",
            ca_bundle="/trusted/cert.pem",
        )

    for call in execute.call_args_list:

        assert call.kwargs["binary"] == (
            "/trusted/openssl"
        )

        assert call.kwargs["ca_bundle"] == (
            "/trusted/cert.pem"
        )


def test_ipv6_destination():

    destination = PinnedDestination(
        hostname="www.example.com",
        ip_address="2606:4700:4700::1111",
    )

    report = run_mock_scan(destination)

    assert report.address_family == "IPv6"

    assert report.ip_address == (
        "2606:4700:4700::1111"
    )


# ==========================================
# 5. Deadline admission - 3 tests
# ==========================================

def test_deadline_before_first_probe(destination):

    with patch(
        f"{MODULE}.prepare_destination",
        return_value=destination,
    ), patch(
        f"{MODULE}.time.monotonic",
        side_effect=[0, 61, 61, 62],
    ), patch(
        f"{MODULE}.execute_tls_probe"
    ) as execute:

        report = scan_tls_protocols(URL)

    execute.assert_not_called()

    assert all(
        result.outcome is HandshakeOutcome.TIMEOUT
        for result in report.results
    )


def test_deadline_before_second_probe(destination):

    with patch(
        f"{MODULE}.prepare_destination",
        return_value=destination,
    ), patch(
        f"{MODULE}.time.monotonic",
        side_effect=[0, 1, 61, 62],
    ), patch(
        f"{MODULE}.execute_tls_probe",
        return_value=make_probe(TLSProtocol.TLS12),
    ) as execute:

        report = scan_tls_protocols(URL)

    execute.assert_called_once()

    assert report.status == "PARTIAL"

    assert report.results[1].reason_code == (
        "SCAN_DEADLINE_EXCEEDED"
    )


def test_duration_nonnegative(destination):

    report = run_mock_scan(destination)

    assert report.duration_seconds >= 0


# ==========================================
# 6. Serialization and privacy - 5 tests
# ==========================================

def test_json_serialization(destination):

    report = run_mock_scan(destination)

    encoded = json.dumps(report.to_dict())

    assert isinstance(encoded, str)


def test_raw_diagnostics_not_serialized(destination):

    report = run_mock_scan(destination)

    encoded = json.dumps(report.to_dict())

    assert "diagnostic_output" not in encoded

    assert "CONNECTION ESTABLISHED" not in encoded


def test_report_immutable(destination):

    report = run_mock_scan(destination)

    with pytest.raises(FrozenInstanceError):

        report.hostname = "modified.example.com"


def test_limitations_present(destination):

    report = run_mock_scan(destination)

    assert len(report.to_dict()["limitations"]) >= 5


def test_result_summary_count(destination):

    report = run_mock_scan(destination)

    data = report.to_dict()

    assert data["summary"]["tested_protocols"] == 2

    assert len(data["results"]) == 2
