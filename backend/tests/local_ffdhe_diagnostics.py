import json
import re
import tempfile

from pathlib import Path
from unittest.mock import patch

from app.core.config import settings

from app.services.openssl_executor import (
    validate_openssl_binary,
)

from app.services.tls_probe_parser import (
    parse_tls_probe,
)

from tests.local_tls_runtime import (
    create_test_certificate,
)

from tests.local_group_runtime import (
    run_group_scenario,
    execute_local_group_probe,
)


# ==========================================
# 1. Restricted Diagnostic Field Registry
# ==========================================

ALLOWED_LABELS = frozenset({
    "Protocol version",
    "Ciphersuite",
    "Verification",
    "Peer Temp Key",
    "Server Temp Key",
    "Negotiated TLS1.3 group",
    "Negotiated TLS1.2 group",
    "Negotiated group",
    "Server Temp Key Group",
})


SAFE_VALUE_PATTERN = re.compile(
    r"[A-Za-z0-9_.,+()/ -]{1,128}",
    re.ASCII,
)


# ==========================================
# 2. Extract Approved Metadata Only
# ==========================================

def extract_safe_diagnostics(probe):

    output = probe.diagnostic_output

    if (
        not isinstance(output, bytes)
        or len(output) > 65536
    ):

        return []

    try:

        decoded = output.decode(
            "utf-8",
            errors="strict",
        )

    except UnicodeDecodeError:

        return []

    fields = []

    for line in decoded.splitlines():

        label, separator, value = (
            line.strip().partition(": ")
        )

        if not separator:

            continue

        if label not in ALLOWED_LABELS:

            continue

        if not SAFE_VALUE_PATTERN.fullmatch(
            value
        ):

            continue

        fields.append({
            "label": label,
            "value": value,
        })

    return fields


# ==========================================
# 3. Inspect Real Local Group Evidence
# ==========================================

def inspect_group(
    binary,
    certificate,
    private_key,
    group_name,
):

    observations = {}

    def inspect_probe(*args, **kwargs):

        probe = execute_local_group_probe(
            *args,
            **kwargs,
        )

        metadata = parse_tls_probe(probe)

        observations.update({
            "probe_status": probe.status.value,

            "returncode": probe.returncode,

            "approved_diagnostic_fields": (
                extract_safe_diagnostics(probe)
            ),

            "parsed_group": (
                metadata.key_exchange_group
            ),

            "parsed_protocol": (
                metadata.negotiated_protocol
            ),

            "parsed_verification": (
                metadata.certificate_verification.value
            ),
        })

        return probe

    with patch(
        "tests.local_group_runtime.execute_local_group_probe",
        side_effect=inspect_probe,
    ):

        result = run_group_scenario(
            binary,
            certificate,
            private_key,
            f"DIAGNOSTIC_{group_name}",
            group_name,
            group_name,
        )

    return {
        "requested_group": group_name,

        "observations": observations,

        "intelligence_outcome": (
            result["finding"]["outcome"]
        ),

        "reason_code": (
            result["finding"]["reason_code"]
        ),
    }


# ==========================================
# 4. Local Diagnostic Execution
# ==========================================

def main():

    binary = validate_openssl_binary(
        settings.openssl_binary
    )

    with tempfile.TemporaryDirectory(
        prefix="tls-ffdhe-diagnostic-"
    ) as directory:

        temporary_path = Path(directory)

        certificate, private_key = (
            create_test_certificate(
                binary,
                temporary_path,
            )
        )

        results = [
            inspect_group(
                binary,
                certificate,
                private_key,
                group_name,
            )
            for group_name in (
                "X25519",
                "ffdhe2048",
                "ffdhe3072",
            )
        ]

    report = {
        "source": "REAL_LOCAL_TLS",
        "network_scope": "LOOPBACK_ONLY",
        "diagnostic_scope": (
            "APPROVED_METADATA_FIELDS_ONLY"
        ),
        "total_scenarios": len(results),
        "temporary_directory_cleaned": (
            not temporary_path.exists()
        ),
        "results": results,
    }

    print(
        "===== RESTRICTED FFDHE DIAGNOSTICS ====="
    )

    print(
        json.dumps(
            report,
            indent=4,
            allow_nan=False,
        )
    )

    print(
        "NO EXTERNAL TLS CONNECTIONS REQUESTED"
    )


if __name__ == "__main__":

    main()
