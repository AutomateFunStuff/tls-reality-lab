"""Budgeted, fail-closed execution boundary for public-native TLS probes.

No route integration or deployment activation is included in this phase.
Deployment-owned configuration, not user input, controls the execution gate.
"""

import json
import math
import os
import re
import signal
import stat
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from collections.abc import Mapping

from app.services.tls_public_chains import validate_chains
from app.security.destination_pinning import PinnedDestination
from app.security.public_native_destination import (
    build_public_native_destination_arguments,
    validate_public_native_destination,
)
from app.services.bounded_process import (
    run_bounded_process,
    ProcessExecutionError,
    ProcessTimeoutError,
    ProcessOutputLimitError,
)
from app.services.scan_budget import ScanBudget, ScanBudgetExhausted, BudgetReason


# These are deliberately not wired to client input, environment variables or API routes.
PUBLIC_NATIVE_EXECUTION_ENABLED = False
EXPECTED_CA_BUNDLE_SHA256 = None
NATIVE_BINARY = Path(__file__).resolve().parents[2] / ".venv" / "native-bin" / "tls_public_tls_probe"

MAX_NATIVE_OUTPUT_BYTES = 262144
APPROVED_GROUPS = frozenset({
    "X25519", "secp256r1", "X448", "secp384r1", "secp521r1",
    "ffdhe2048", "ffdhe3072", "X25519MLKEM768", "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024",
})
GROUP_ALIASES = {group.lower(): group for group in APPROVED_GROUPS}
GROUP_ALIASES.update({
    "prime256v1": "secp256r1", "p-256": "secp256r1",
    "p-384": "secp384r1", "p-521": "secp521r1",
})
APPROVED_CIPHERS = frozenset({
    "TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256",
})
FIXED_EVIDENCE = {
    "source": "NATIVE_PUBLIC_TLS_PROBE",
    "network_scope": "PUBLIC_TLS_ONLY",
    "negotiated_protocol": "TLSv1.3",
    "group_id_namespace": "OPENSSL_NID",
    "certificate_verification": "VERIFIED",
    "hostname_verification": "VERIFIED",
    "revocation_status": "NOT_ASSESSED",
    "client_authentication": "NOT_ASSESSED",
    "overall_pqc_readiness": "NOT_ASSESSED",
}
EVIDENCE_FIELDS = frozenset(FIXED_EVIDENCE) | {
    "hostname", "ip_address", "port", "requested_group", "openssl_runtime_version",
    "negotiated_cipher", "negotiated_group_id", "negotiated_group",
    "alternative_group_name", "peer_signature_scheme", "handshake_completed",
    "session_reused", "peer_chain_length", "verified_chain_length",
    "ca_bundle_sha256", "ca_certificate_count",
}


class PublicNativeExecutionError(ValueError):
    """Sanitized preflight or evidence validation failure."""


class PublicNativeStatus(str, Enum):
    DISABLED = "DISABLED"
    COMPLETED = "COMPLETED"
    TIMEOUT = "TIMEOUT"
    OUTPUT_LIMIT = "OUTPUT_LIMIT"
    EXECUTION_FAILED = "EXECUTION_FAILED"
    DESTINATION_REJECTED = "DESTINATION_REJECTED"
    TRUST_FAILED = "TRUST_FAILED"
    CONNECTION_FAILED = "CONNECTION_FAILED"
    HANDSHAKE_FAILED = "HANDSHAKE_FAILED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    EVIDENCE_REJECTED = "EVIDENCE_REJECTED"


@dataclass(frozen=True, slots=True)
class PublicNativeProbeResult:
    status: PublicNativeStatus
    evidence: Mapping | None = None
    duration_seconds: float | None = None


def require(condition, reason):
    if not condition:
        raise PublicNativeExecutionError(reason)


def validate_group(group):
    require(type(group) is str and group in APPROVED_GROUPS, "GROUP_NOT_APPROVED")


def validate_expected_digest(value):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            "CA_TRUST_POLICY_UNCONFIGURED")
    return value


def validate_native_binary():
    try:
        information = NATIVE_BINARY.lstat()
        require(stat.S_ISREG(information.st_mode)
                and information.st_uid in (0, os.geteuid())
                and information.st_mode & 0o022 == 0
                and os.access(NATIVE_BINARY, os.X_OK),
                "INVALID_NATIVE_EXECUTABLE")
        resolved = NATIVE_BINARY.resolve(strict=True)
        require(resolved.is_absolute(), "INVALID_NATIVE_EXECUTABLE")
        return resolved
    except (OSError, RuntimeError):
        raise PublicNativeExecutionError("NATIVE_EXECUTABLE_UNAVAILABLE") from None


def build_public_native_probe_command(destination: PinnedDestination, group: str):
    validate_group(group)
    args = build_public_native_destination_arguments(destination)
    return (str(validate_native_binary()), *args, group)


def reject_duplicate_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def reject_json_constant(_):
    raise PublicNativeExecutionError("INVALID_JSON_CONSTANT")


def identifier(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.+\-]{1,128}", value) is not None,
            "INVALID_IDENTIFIER")
    return value


def integer(value, low, high):
    require(type(value) is int and low <= value <= high, "INVALID_INTEGER")


def parse_public_native_output(output, destination, group, expected_digest):
    pinned = validate_public_native_destination(destination)
    validate_group(group)
    validate_expected_digest(expected_digest)
    require(type(output) is bytes and 1 <= len(output) <= MAX_NATIVE_OUTPUT_BYTES,
            "INVALID_NATIVE_OUTPUT_SIZE")
    try:
        evidence = json.loads(output.decode("utf-8", errors="strict"),
                              object_pairs_hook=reject_duplicate_fields,
                              parse_constant=reject_json_constant)
    except PublicNativeExecutionError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        raise PublicNativeExecutionError("INVALID_NATIVE_JSON") from None

    require(type(evidence) is dict and evidence.keys() == EVIDENCE_FIELDS | {"certificate_evidence"},
            "INVALID_EVIDENCE_FIELDS")
    expected = {
        **FIXED_EVIDENCE,
        "hostname": pinned.hostname, "ip_address": pinned.ip_address,
        "requested_group": group, "ca_bundle_sha256": expected_digest,
    }
    for field, value in expected.items():
        require(type(evidence[field]) is str and evidence[field] == value,
                "EVIDENCE_BINDING_MISMATCH")
    integer(evidence["port"], 443, 443)
    integer(evidence["negotiated_group_id"], 1, 2147483647)
    integer(evidence["peer_chain_length"], 1, 10)
    integer(evidence["verified_chain_length"], 1, 10)
    integer(evidence["ca_certificate_count"], 1, 256)
    require(evidence["handshake_completed"] is True and evidence["session_reused"] is False,
            "HANDSHAKE_NOT_CONFIRMED")
    identifier(evidence["openssl_runtime_version"])
    cipher = identifier(evidence["negotiated_cipher"])
    require(cipher in APPROVED_CIPHERS, "UNAPPROVED_CIPHER")
    for field in ("negotiated_group", "alternative_group_name"):
        require(GROUP_ALIASES.get(identifier(evidence[field]).lower()) == group,
                "GROUP_MISMATCH")
    if evidence["peer_signature_scheme"] is not None:
        identifier(evidence["peer_signature_scheme"])
    try:
        evidence["certificate_evidence"] = validate_chains(evidence)
    except (ValueError, RecursionError):
        raise PublicNativeExecutionError("INVALID_CERTIFICATE_CHAINS") from None
    return MappingProxyType(evidence)


ERROR_STATUS = MappingProxyType({
    b"PUBLIC_EXECUTION_DISABLED\n": PublicNativeStatus.DISABLED,
    b"DESTINATION_POLICY_REJECTED\n": PublicNativeStatus.DESTINATION_REJECTED,
    b"CA_TRUST_FAILED\n": PublicNativeStatus.TRUST_FAILED,
    b"CONNECTION_FAILED\n": PublicNativeStatus.CONNECTION_FAILED,
    b"DEADLINE_EXCEEDED\n": PublicNativeStatus.TIMEOUT,
    b"HANDSHAKE_NOT_CONFIRMED\n": PublicNativeStatus.HANDSHAKE_FAILED,
    b"CERTIFICATE_VERIFICATION_FAILED\n": PublicNativeStatus.VERIFICATION_FAILED,
    b"EVIDENCE_REJECTED\n": PublicNativeStatus.EVIDENCE_REJECTED,
})


def execute_public_native_probe(destination: PinnedDestination, group: str, *, budget: ScanBudget):
    require(type(budget) is ScanBudget, "INVALID_SCAN_BUDGET")
    pinned = validate_public_native_destination(destination)
    validate_group(group)

    # Gate precedes executable lookup, process launch and budget allocation.
    if PUBLIC_NATIVE_EXECUTION_ENABLED is not True:
        return PublicNativeProbeResult(PublicNativeStatus.DISABLED)

    expected_digest = validate_expected_digest(EXPECTED_CA_BUNDLE_SHA256)
    command = build_public_native_probe_command(pinned, group)

    with budget.probe() as allocation:
        timeout = min(allocation.timeout_seconds, budget.snapshot().remaining_seconds)
        if timeout <= 0:
            raise ScanBudgetExhausted(BudgetReason.DEADLINE_EXCEEDED)

        try:
            result = run_bounded_process(command, timeout=timeout,
                                         max_output_bytes=MAX_NATIVE_OUTPUT_BYTES)
        except ProcessTimeoutError:
            return PublicNativeProbeResult(PublicNativeStatus.TIMEOUT)
        except ProcessOutputLimitError:
            return PublicNativeProbeResult(PublicNativeStatus.OUTPUT_LIMIT)
        except ProcessExecutionError:
            return PublicNativeProbeResult(PublicNativeStatus.EXECUTION_FAILED)

        if result.returncode != 0:
            # A partial stdout report is never accepted, even with a known error code.
            status = (PublicNativeStatus.TIMEOUT if result.returncode == -signal.SIGALRM
                      else ERROR_STATUS.get(result.stderr, PublicNativeStatus.EXECUTION_FAILED))
            return PublicNativeProbeResult(status)

        if result.stderr:
            return PublicNativeProbeResult(PublicNativeStatus.EVIDENCE_REJECTED)

        duration = result.duration_seconds
        if (type(duration) not in (int, float) or not math.isfinite(duration)
                or not 0 <= duration <= timeout):
            return PublicNativeProbeResult(PublicNativeStatus.EVIDENCE_REJECTED)
        try:
            evidence = parse_public_native_output(result.stdout, pinned, group, expected_digest)
        except (PublicNativeExecutionError, ValueError):
            return PublicNativeProbeResult(PublicNativeStatus.EVIDENCE_REJECTED)
        return PublicNativeProbeResult(PublicNativeStatus.COMPLETED, evidence, duration)
