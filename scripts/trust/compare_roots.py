"""Offline root inventory comparison. Never grants trust or changes a keychain."""
import argparse
import base64
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys

builder = runpy.run_path(str(Path(__file__).with_name("build_candidate.py")))
sha = builder["sha"]
require = builder["require"]
OPENSSL = "/opt/homebrew/opt/openssl@3/bin/openssl" if sys.platform == "darwin" else "openssl"
KEYCHAIN = "/System/Library/Keychains/SystemRootCertificates.keychain"
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+?)\r?\n-----END CERTIFICATE-----")


def inventory(data):
    require(0 < len(data) <= 1048576, "Invalid inventory size")
    result = {}
    end = 0
    for index, match in enumerate(PEM.finditer(data), 1):
        require(index <= 512, "Too many certificates")
        require(not data[end:match.start()].strip(), "Unexpected text between certificates")
        der = base64.b64decode(b"".join(match[1].splitlines()), validate=True)
        require(der, "Empty certificate")
        # Reject invalid certificates and trailing bytes inside a PEM block.
        parsed = subprocess.run([OPENSSL, "x509", "-inform", "DER", "-outform", "DER"],
                                input=der, capture_output=True, timeout=5, env=builder["ENV"])
        require(parsed.returncode == 0 and parsed.stdout == der, "Invalid DER certificate")
        fingerprint = sha(der)
        require(fingerprint not in result, "Duplicate certificate")
        result[fingerprint] = index
        end = match.end()
    require(result and not data[end:].strip(), "Empty or incomplete inventory")
    return result


def compare(candidate, reference):
    left, right = inventory(candidate), inventory(reference)
    def difference(a, b):
        return [{"position": a[key], "der_sha256": key} for key in sorted(a.keys() - b.keys())]
    return dict(candidate_count=len(left), reference_count=len(right),
                candidate_only_count=len(left.keys() - right.keys()),
                reference_only_count=len(right.keys() - left.keys()),
                shared_count=len(left.keys() & right.keys()),
                candidate_only=difference(left, right), reference_only=difference(right, left),
                candidate_sha256=sha(candidate), reference_sha256=sha(reference),
                scope="OFFLINE_INVENTORY_ONLY", trust_approval="NOT_ASSESSED",
                provenance="NOT_AUTHENTICATED", tls_server_purpose="NOT_ASSESSED")


def installed():
    policy = builder["load_policy"](builder["POLICY"])
    data = builder["candidate"](builder["read_file"](builder["SOURCE"]), policy)
    builder["publish"](Path.home() / ".tls-reality-lab", data, check_only=True)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, help="Local certificate-only PEM file")
    parser.add_argument("--sha256", help="Separately obtained digest of the reference file")
    parser.add_argument("--details", action="store_true", help="Inspect differing certificates offline")
    args = parser.parse_args()
    if (args.reference is None) != (args.sha256 is None):
        parser.error("--reference and --sha256 must be supplied together")
    require(sys.platform == "darwin", "This candidate policy requires macOS")
    candidate = installed()
    if args.reference is None:
        reference = subprocess.run(
            ["/usr/bin/security", "find-certificate", "-a", "-p", KEYCHAIN],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True,
            env=builder["ENV"]).stdout
        source = KEYCHAIN
    else:
        reference = builder["read_file"](args.reference)
        require(sha(reference) == args.sha256, "Reference digest mismatch")
        source = args.reference.name
    report = compare(candidate, reference)
    report.update(reference_source=source, reference_pin_checked=args.reference is not None)
    if args.details:
        details = runpy.run_path(str(Path(__file__).with_name("root_details.py")))
        details["enrich"](report, candidate, reference, builder, PEM)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit("Stopped: " + str(exc))
