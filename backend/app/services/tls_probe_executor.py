import os

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from app.core.config import settings

from app.security.destination_pinning import (
    PinnedDestination,
    build_connection_arguments,
)

from app.services.openssl_executor import (
    validate_openssl_binary,
    OpenSSLExecutionError,
)

from app.services.bounded_process import (
    run_bounded_process,
    ProcessExecutionError,
    ProcessTimeoutError,
    ProcessOutputLimitError,
)


# ==========================================
# 1. Execution Policy
# ==========================================

PROBE_TIMEOUT_SECONDS = 10

PROBE_MAX_OUTPUT_BYTES = 65536

DEFAULT_CA_BUNDLE = (
    "/opt/homebrew/etc/ca-certificates/cert.pem"
)


class TLSProbeError(ValueError):
    """Invalid TLS probe configuration."""


class TLSProtocol(str, Enum):

    TLS12 = "TLSv1.2"

    TLS13 = "TLSv1.3"


class TLSProbeStatus(str, Enum):

    COMPLETED = "COMPLETED"

    NONZERO_EXIT = "NONZERO_EXIT"

    TIMEOUT = "TIMEOUT"

    OUTPUT_LIMIT = "OUTPUT_LIMIT"

    EXECUTION_FAILED = "EXECUTION_FAILED"


# ==========================================
# 2. Transient Execution Result
# ==========================================

@dataclass(frozen=True, slots=True)
class TLSProbeResult:

    protocol: TLSProtocol

    status: TLSProbeStatus

    returncode: int | None = None

    duration_seconds: float | None = None

    diagnostic_output: bytes = field(
        default=b"",
        repr=False,
    )

    @property
    def output_bytes(self) -> int:

        return len(self.diagnostic_output)


# ==========================================
# 3. CA Bundle Validation
# ==========================================

def validate_ca_bundle(
    ca_bundle: str,
) -> str:

    if (
        not isinstance(ca_bundle, str)
        or not ca_bundle
        or "\x00" in ca_bundle
    ):

        raise TLSProbeError(
            "Invalid CA bundle configuration."
        )

    path = Path(ca_bundle)

    if not path.is_absolute():

        raise TLSProbeError(
            "Absolute CA bundle path required."
        )

    try:

        resolved = path.resolve(strict=True)

        if (
            not resolved.is_file()
            or not os.access(resolved, os.R_OK)
            or resolved.stat().st_size == 0
        ):

            raise TLSProbeError(
                "Invalid CA bundle file."
            )

    except (OSError, RuntimeError):

        raise TLSProbeError(
            "CA bundle is unavailable."
        ) from None

    return str(resolved)


def get_ca_bundle() -> str:

    return os.environ.get(
        "TLS_LAB_CA_BUNDLE",
        DEFAULT_CA_BUNDLE,
    )


# ==========================================
# 4. Destination Validation
# ==========================================

def validate_probe_destination(
    destination: PinnedDestination,
) -> None:

    if type(destination) is not PinnedDestination:

        raise TLSProbeError(
            "A pinned destination is required."
        )

    if (
        type(destination.port) is not int
        or destination.port != 443
    ):

        raise TLSProbeError(
            "Only integer TCP port 443 is allowed."
        )

    try:

        # Revalidate canonical hostname and IP.
        PinnedDestination(
            hostname=destination.hostname,
            ip_address=destination.ip_address,
            port=destination.port,
        )

    except ValueError:

        raise TLSProbeError(
            "Invalid pinned destination."
        ) from None


# ==========================================
# 5. Restricted Command Construction
# ==========================================

def build_tls_probe_command(
    destination: PinnedDestination,
    protocol: TLSProtocol,
    *,
    binary: str | None = None,
    ca_bundle: str | None = None,
) -> tuple[str, ...]:

    validate_probe_destination(destination)

    if not isinstance(protocol, TLSProtocol):

        raise TLSProbeError(
            "Unsupported TLS probe protocol."
        )

    try:

        executable = validate_openssl_binary(
            settings.openssl_binary
            if binary is None
            else binary
        )

    except OpenSSLExecutionError:

        raise TLSProbeError(
            "OpenSSL configuration is unavailable."
        ) from None

    trust_bundle = validate_ca_bundle(
        get_ca_bundle()
        if ca_bundle is None
        else ca_bundle
    )

    protocol_flag = (
        "-tls1_2"
        if protocol is TLSProtocol.TLS12
        else "-tls1_3"
    )

    return (
        executable,

        "s_client",

        *build_connection_arguments(
            destination
        ),

        protocol_flag,

        "-brief",

        "-no-interactive",

        "-no_ign_eof",

        "-no_ticket",

        "-verify_return_error",

        "-CAfile",
        trust_bundle,

        "-no-CApath",

        "-no-CAstore",
    )


# ==========================================
# 6. Restricted Probe Execution
# ==========================================

def execute_tls_probe(
    destination: PinnedDestination,
    protocol: TLSProtocol,
    *,
    binary: str | None = None,
    ca_bundle: str | None = None,
) -> TLSProbeResult:

    command = build_tls_probe_command(
        destination,
        protocol,
        binary=binary,
        ca_bundle=ca_bundle,
    )

    try:

        result = run_bounded_process(
            command,
            timeout=PROBE_TIMEOUT_SECONDS,
            max_output_bytes=PROBE_MAX_OUTPUT_BYTES,
        )

    except ProcessTimeoutError:

        return TLSProbeResult(
            protocol=protocol,
            status=TLSProbeStatus.TIMEOUT,
        )

    except ProcessOutputLimitError:

        return TLSProbeResult(
            protocol=protocol,
            status=TLSProbeStatus.OUTPUT_LIMIT,
        )

    except ProcessExecutionError:

        return TLSProbeResult(
            protocol=protocol,
            status=TLSProbeStatus.EXECUTION_FAILED,
        )

    status = (
        TLSProbeStatus.COMPLETED
        if result.returncode == 0
        else TLSProbeStatus.NONZERO_EXIT
    )

    # OpenSSL brief handshake diagnostics are
    # written to stderr. Do not propagate stdout,
    # which may contain peer application data.

    return TLSProbeResult(
        protocol=protocol,
        status=status,
        returncode=result.returncode,
        duration_seconds=result.duration_seconds,
        diagnostic_output=result.stderr,
    )
