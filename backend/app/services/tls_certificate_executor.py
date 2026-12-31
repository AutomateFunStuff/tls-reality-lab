import json
import math
import os
import stat

from dataclasses import dataclass
from pathlib import Path

from app.services.bounded_process import (
    run_bounded_process,
    ProcessExecutionError,
    ProcessTimeoutError,
    ProcessOutputLimitError,
)

from app.services.tls_certificate_metadata import (
    CertificateMetadata,
    CertificateMetadataError,
    parse_certificate_metadata,
)


# ==========================================
# 1. Restricted Execution Configuration
# ==========================================

MAX_CERTIFICATE_BYTES = 262144

MAX_NATIVE_OUTPUT_BYTES = 65536

NATIVE_TIMEOUT_SECONDS = 12

BACKEND_DIRECTORY = (
    Path(__file__).resolve().parents[2]
)

NATIVE_BINARY = (
    BACKEND_DIRECTORY
    / ".venv"
    / "native-bin"
    / "tls_certificate_probe"
)


class CertificateExecutionError(ValueError):
    pass


# ==========================================
# 2. Immutable Extraction Result
# ==========================================

@dataclass(frozen=True, slots=True)
class CertificateExtractionResult:

    certificate: CertificateMetadata

    duration_seconds: float

    native_output_bytes: int

    source: str = "REAL_NATIVE_X509_API"

    network_scope: str = "OFFLINE"

    def to_dict(self):

        return {
            "source": self.source,
            "network_scope": self.network_scope,
            "certificate": self.certificate.to_dict(),
            "duration_seconds": self.duration_seconds,
            "native_output_bytes": self.native_output_bytes,
            "metadata_validation": "PASSED",
            "certificate_trust": "NOT_ASSESSED",
            "tls_authentication": "NOT_ASSESSED",
            "certificate_chain_readiness": "NOT_ASSESSED",
            "overall_pqc_readiness": "NOT_ASSESSED",
        }


# ==========================================
# 3. Native Executable Validation
# ==========================================

def validate_native_binary():

    try:

        information = NATIVE_BINARY.lstat()

        if (
            not stat.S_ISREG(information.st_mode)
            or not os.access(NATIVE_BINARY, os.X_OK)
        ):

            raise CertificateExecutionError(
                "INVALID_NATIVE_EXECUTABLE"
            )

        return NATIVE_BINARY.resolve(strict=True)

    except (OSError, RuntimeError):

        raise CertificateExecutionError(
            "NATIVE_EXECUTABLE_UNAVAILABLE"
        ) from None


# ==========================================
# 4. Public Certificate Path Validation
# ==========================================

def validate_certificate_path(value):

    if not isinstance(value, (str, Path)):

        raise CertificateExecutionError(
            "INVALID_CERTIFICATE_PATH"
        )

    raw_path = str(value)

    if (
        not raw_path
        or len(raw_path) > 4096
        or any(
            ord(character) < 32
            or ord(character) == 127
            for character in raw_path
        )
    ):

        raise CertificateExecutionError(
            "INVALID_CERTIFICATE_PATH"
        )

    path = Path(raw_path)

    if not path.is_absolute():

        raise CertificateExecutionError(
            "INVALID_CERTIFICATE_PATH"
        )

    try:

        information = path.lstat()

    except (OSError, ValueError):

        raise CertificateExecutionError(
            "CERTIFICATE_FILE_UNAVAILABLE"
        ) from None

    if not stat.S_ISREG(information.st_mode):

        raise CertificateExecutionError(
            "INVALID_CERTIFICATE_FILE_TYPE"
        )

    if not (
        1 <= information.st_size
        <= MAX_CERTIFICATE_BYTES
    ):

        raise CertificateExecutionError(
            "INVALID_CERTIFICATE_FILE_SIZE"
        )

    # Preserve the original path so the native
    # executable can independently enforce O_NOFOLLOW.

    return path


# ==========================================
# 5. Fixed Native Command Construction
# ==========================================

def build_certificate_probe_command(
    certificate_path,
):

    binary = validate_native_binary()

    certificate = validate_certificate_path(
        certificate_path
    )

    return (
        str(binary),
        str(certificate),
    )


# ==========================================
# 6. Strict JSON Decoding
# ==========================================

def reject_duplicate_fields(pairs):

    result = {}

    for key, value in pairs:

        if key in result:

            raise CertificateExecutionError(
                "DUPLICATE_JSON_FIELD"
            )

        result[key] = value

    return result


def reject_json_constant(value):

    raise CertificateExecutionError(
        "INVALID_JSON_CONSTANT"
    )


def parse_native_certificate_output(output):

    if type(output) is not bytes:

        raise CertificateExecutionError(
            "INVALID_NATIVE_OUTPUT_TYPE"
        )

    if not (
        1 <= len(output)
        <= MAX_NATIVE_OUTPUT_BYTES
    ):

        raise CertificateExecutionError(
            "INVALID_NATIVE_OUTPUT_SIZE"
        )

    try:

        decoded = output.decode(
            "utf-8",
            errors="strict",
        )

        payload = json.loads(
            decoded,
            object_pairs_hook=reject_duplicate_fields,
            parse_constant=reject_json_constant,
        )

    except CertificateExecutionError:

        raise

    except (
        UnicodeError,
        ValueError,
        RecursionError,
    ):

        raise CertificateExecutionError(
            "INVALID_NATIVE_JSON"
        ) from None

    try:

        return parse_certificate_metadata(
            payload
        )

    except CertificateMetadataError:

        raise CertificateExecutionError(
            "INVALID_NATIVE_CERTIFICATE_METADATA"
        ) from None


# ==========================================
# 7. Restricted Certificate Extraction
# ==========================================

def extract_certificate_metadata(
    certificate_path,
):

    command = build_certificate_probe_command(
        certificate_path
    )

    try:

        execution = run_bounded_process(
            command,
            timeout=NATIVE_TIMEOUT_SECONDS,
            max_output_bytes=MAX_NATIVE_OUTPUT_BYTES,
        )

    except ProcessTimeoutError:

        raise CertificateExecutionError(
            "NATIVE_CERTIFICATE_TIMEOUT"
        ) from None

    except ProcessOutputLimitError:

        raise CertificateExecutionError(
            "NATIVE_CERTIFICATE_OUTPUT_LIMIT"
        ) from None

    except ProcessExecutionError:

        raise CertificateExecutionError(
            "NATIVE_CERTIFICATE_EXECUTION_FAILED"
        ) from None

    # Never parse partial output from a failed process.

    if execution.returncode != 0:

        raise CertificateExecutionError(
            "NATIVE_CERTIFICATE_EXTRACTION_FAILED"
        )

    if execution.stderr:

        raise CertificateExecutionError(
            "UNEXPECTED_NATIVE_DIAGNOSTICS"
        )

    certificate = parse_native_certificate_output(
        execution.stdout
    )

    duration = execution.duration_seconds

    if (
        type(duration) not in (int, float)
        or not math.isfinite(duration)
        or not 0 <= duration <= 15
    ):

        raise CertificateExecutionError(
            "INVALID_NATIVE_DURATION"
        )

    return CertificateExtractionResult(
        certificate=certificate,
        duration_seconds=float(duration),
        native_output_bytes=len(
            execution.stdout
        ),
    )
