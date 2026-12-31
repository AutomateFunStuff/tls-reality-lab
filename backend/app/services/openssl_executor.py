import os
import subprocess

from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from app.core.config import settings


# ==========================================
# 1. Execution Policy
# ==========================================

MAX_OUTPUT_BYTES = 262144

EXECUTION_TIMEOUT_SECONDS = 5


class OpenSSLExecutionError(RuntimeError):
    """Raised when an approved OpenSSL operation fails."""


# ==========================================
# 2. Approved Operations
# ==========================================

class OpenSSLOperation(str, Enum):

    VERSION = "version"

    TLS_GROUPS = "tls_groups"

    TLS_CIPHERS = "tls_ciphers"

    KEM_ALGORITHMS = "kem_algorithms"

    SIGNATURE_ALGORITHMS = "signature_algorithms"

    TLS_SIGNATURE_ALGORITHMS = "tls_signature_algorithms"


APPROVED_COMMANDS = {

    OpenSSLOperation.VERSION:
        ("version",),

    OpenSSLOperation.TLS_GROUPS:
        ("list", "-tls-groups"),

    OpenSSLOperation.TLS_CIPHERS:
        ("ciphers", "-s", "-v", "ALL"),

    OpenSSLOperation.KEM_ALGORITHMS:
        ("list", "-kem-algorithms"),

    OpenSSLOperation.SIGNATURE_ALGORITHMS:
        ("list", "-signature-algorithms"),

    OpenSSLOperation.TLS_SIGNATURE_ALGORITHMS:
        ("list", "-tls-signature-algorithms"),

}


# ==========================================
# 3. Execution Result
# ==========================================

@dataclass(frozen=True, slots=True)
class OpenSSLResult:

    operation: OpenSSLOperation

    output: str


# ==========================================
# 4. Binary Validation
# ==========================================

def validate_openssl_binary(binary: str) -> str:

    if not isinstance(binary, str) or not binary:

        raise OpenSSLExecutionError(
            "Invalid OpenSSL configuration."
        )

    if "\x00" in binary:

        raise OpenSSLExecutionError(
            "Invalid OpenSSL executable path."
        )

    path = Path(binary)

    if not path.is_absolute():

        raise OpenSSLExecutionError(
            "An absolute OpenSSL path is required."
        )

    try:

        resolved = path.resolve(strict=True)

    except (OSError, RuntimeError, ValueError):

        raise OpenSSLExecutionError(
            "OpenSSL executable is unavailable."
        ) from None

    if not resolved.is_file():

        raise OpenSSLExecutionError(
            "Invalid OpenSSL executable."
        )

    if not os.access(resolved, os.X_OK):

        raise OpenSSLExecutionError(
            "OpenSSL executable is not executable."
        )

    return str(resolved)


# ==========================================
# 5. Restricted Environment
# ==========================================

def build_execution_environment() -> dict[str, str]:

    return {

        "PATH": "/usr/bin:/bin",

        "LANG": "C",

        "LC_ALL": "C",

        "OPENSSL_CONF": os.devnull,

    }


# ==========================================
# 6. Command Construction
# ==========================================

def build_openssl_command(
    operation: OpenSSLOperation,
    *,
    binary: str | None = None,
) -> tuple[str, ...]:

    if not isinstance(operation, OpenSSLOperation):

        raise OpenSSLExecutionError(
            "Unapproved OpenSSL operation."
        )

    executable = validate_openssl_binary(

        settings.openssl_binary
        if binary is None
        else binary

    )

    return (

        executable,

        *APPROVED_COMMANDS[operation],

    )


# ==========================================
# 7. Capability Execution
# ==========================================

def execute_openssl(
    operation: OpenSSLOperation,
    *,
    binary: str | None = None,
) -> OpenSSLResult:

    command = build_openssl_command(

        operation,

        binary=binary,

    )

    try:

        completed = subprocess.run(

            command,

            stdin=subprocess.DEVNULL,

            stdout=subprocess.PIPE,

            stderr=subprocess.DEVNULL,

            shell=False,

            timeout=EXECUTION_TIMEOUT_SECONDS,

            env=build_execution_environment(),

            check=False,

        )

    except subprocess.TimeoutExpired:

        raise OpenSSLExecutionError(
            "OpenSSL operation timed out."
        ) from None

    except OSError:

        raise OpenSSLExecutionError(
            "OpenSSL execution failed."
        ) from None

    if completed.returncode != 0:

        raise OpenSSLExecutionError(
            "OpenSSL operation was unsuccessful."
        )

    if len(completed.stdout) > MAX_OUTPUT_BYTES:

        raise OpenSSLExecutionError(
            "OpenSSL output exceeds allowed size."
        )

    try:

        output = completed.stdout.decode(
            "utf-8",
            errors="strict",
        ).strip()

    except UnicodeDecodeError:

        raise OpenSSLExecutionError(
            "Invalid OpenSSL output encoding."
        ) from None

    if not output:

        raise OpenSSLExecutionError(
            "OpenSSL returned no capability data."
        )

    return OpenSSLResult(

        operation=operation,

        output=output,

    )
