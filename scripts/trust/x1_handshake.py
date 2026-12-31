"""Explicit one-shot pinned-root interoperability check. Default mode is offline."""
import argparse
import base64
import ssl
import contextlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

BASE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(BASE / "backend"))
from app.security.tls_anchor_pins import PINS
from app.security.tls_origin_policy import X1_ANCHOR, X1_HOST, X1_ORIGIN, authorize_origin
from app.security.dns_resolver import resolve_public_destination
from app.security.public_native_destination import pin_public_native_destination
from app.services import tls_public_native_executor as native
from app.services.scan_budget import ScanBudget, ScanBudgetConfig

x1 = runpy.run_path(str(BASE / "scripts/trust/check_x1.py"))
require = x1["require"]
HOST = X1_HOST
GROUP = "X25519"
HYBRID = "X25519MLKEM768"
NATIVE = BASE / "backend/tests/native"


def destination(origin=X1_ORIGIN):
    target = authorize_origin(origin)
    result = resolve_public_destination(target.origin)
    pin = pin_public_native_destination(result)
    require(pin.hostname == target.hostname and pin.port == 443, "Unexpected endpoint")
    return pin


def select_pinned(data, anchor):
    der_hash, pem_hash = PINS[anchor]
    found = []
    for match in x1["roots"]["PEM"].finditer(data):
        der = base64.b64decode(b"".join(match[1].splitlines()), validate=True)
        if x1["sha"](der) == der_hash:
            found.append(ssl.DER_cert_to_PEM_cert(der).encode("ascii"))
    require(len(found) == 1 and x1["sha"](found[0]) == pem_hash, "ANCHOR_UNAVAILABLE")
    return found[0]


def preflight(data, flags, anchor):
    if anchor == X1_ANCHOR:
        x1["check"](data, flags)
        return x1["select_x1"](data)
    pem = select_pinned(data, anchor)
    with tempfile.TemporaryDirectory(prefix="tls-anchor-") as folder:
        path = Path(folder) / "root.pem"
        path.write_bytes(pem)
        path.chmod(0o600)
        run = x1["builder"]["run"]
        openssl = x1["roots"]["OPENSSL"]
        run([openssl, "verify", "-trusted", path, "-check_ss_sig", path])
        roles = run([openssl, "x509", "-in", path, "-noout", "-purpose"])
        require("SSL server CA : Yes" in roles.splitlines(), "ANCHOR_UNAVAILABLE")
        x1["builder"]["verify"](pem, 1, flags, installed=path)
    return pem


def build(folder, pem, pin, flags, group=GROUP):
    require(group in (GROUP, HYBRID), "Unexpected X1 group")
    target = authorize_origin("https://" + pin.hostname)
    require(pin.hostname == target.hostname and pin.port == 443, "Unexpected endpoint")
    native.validate_public_native_destination(pin)
    require(x1["sha"](pem) == PINS[target.anchor][1], "Unexpected trust anchor")
    cert = folder / "x1.pem"
    cert.write_bytes(pem)
    cert.chmod(0o600)
    # Private executable accepts no target arguments.
    wrapper = folder / "once.c"
    wrapper.write_text('''#define main tls_x1_entry
#include "tls_public_tls_probe.c"
#undef main
int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1) return 2;
    char *args[] = {"x1", X1_ADDRESS, X1_HOST, X1_GROUP, NULL};
    return tls_x1_entry(4, args);
}
''')
    exe = folder / "x1-once"
    sources = [NATIVE / (s + ".c") for s in (
        "tls_public_tls_client", "tls_public_destination_policy",
        "tls_public_certificate_evidence", "tls_public_ca_store")]
    x1["builder"]["run"](["/usr/bin/cc", "-std=c11", "-O2", "-pedantic", "-Wall",
        "-Wextra", "-Werror", "-I", NATIVE, "-DTLS_LAB_ENABLE_PUBLIC_NATIVE=1",
        "-DX1_ADDRESS=" + json.dumps(pin.ip_address), "-DX1_HOST=" + json.dumps(pin.hostname),
        "-DX1_GROUP=" + json.dumps(group),
        "-DTLS_LAB_PUBLIC_CA_BUNDLE=" + json.dumps(str(cert)),
        "-DTLS_LAB_PUBLIC_CA_SHA256=" + json.dumps(PINS[target.anchor][1]),
        wrapper, *sources, *flags, "-lssl", "-lcrypto", "-o", exe])
    exe.chmod(0o700)
    return exe


def summary(evidence, expected=X1_ANCHOR):
    chain = evidence["certificate_evidence"]["verified_chain"]
    anchor = chain[-1]["certificate"]["sha256_fingerprint"].lower()
    require(evidence["ca_certificate_count"] == 1 and anchor == PINS[expected][0],
            "Verified chain did not end at pinned X1" if expected == X1_ANCHOR else "Wrong pinned root")
    fields = ("hostname", "port", "negotiated_protocol", "negotiated_group",
              "negotiated_cipher", "peer_signature_scheme", "verified_chain_length",
              "hostname_verification", "certificate_verification", "revocation_status")
    # Copy only the certificate metadata from the already validated native session.
    chains = {name: [{**item["certificate"], "extensions": dict(item["extensions"])}
                     for item in evidence["certificate_evidence"][name]]
              for name in ("peer_chain", "verified_chain")}
    return {**{key: evidence[key] for key in fields}, "anchor": expected, **chains}


def once(exe, pin, group=GROUP, *, anchor=X1_ANCHOR):
    require(group in (GROUP, HYBRID), "Unexpected X1 group")
    budget = ScanBudget(ScanBudgetConfig(max_probes=1))
    with budget.probe() as allocation:
        result = native.run_bounded_process((str(exe),), timeout=allocation.timeout_seconds,
                                             max_output_bytes=native.MAX_NATIVE_OUTPUT_BYTES)
    if result.returncode or result.stderr:
        status = native.ERROR_STATUS.get(result.stderr)
        raise ValueError(status.value if status else "Native handshake failed")
    evidence = native.parse_public_native_output(result.stdout, pin, group, PINS[anchor][1])
    require(evidence["negotiated_group"].lower() == group.lower(), "Negotiated group mismatch")
    return {**summary(evidence, anchor), "requested_group": group,
            "hybrid_key_exchange": group == HYBRID,
            "overall_pqc_readiness": "NOT_ASSESSED"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--connect-x1-once", dest="group", action="store_const", const=GROUP,
                      help="One X25519 handshake with the authorized origin")
    mode.add_argument("--connect-x1-hybrid-once", dest="group", action="store_const", const=HYBRID,
                      help="One X25519MLKEM768 handshake with the authorized origin" + " without fallback")
    parser.add_argument("--url", action="append", metavar="HTTPS_ORIGIN",
                        help="Check one authorized HTTPS origin. Offline without a connect flag.")
    parser.add_argument("--json-only", action="store_true", help="Emit only the final JSON report")
    args = parser.parse_args(argv)
    if args.url is not None and len(args.url) != 1:
        parser.error("Supply exactly one URL")
    target = authorize_origin(args.url[0] if args.url else X1_ORIGIN)
    group = args.group
    if group is None and args.url:
        print(json.dumps(dict(origin=target.origin, port=target.port, anchor=target.anchor,
                              authorization="ALLOWED", mode="OFFLINE",
                              dns_performed=False, handshake_performed=False), indent=2))
        return
    if group is None:
        print("OFFLINE. No DNS lookup or TLS handshake requested.")
        return
    require(sys.platform == "darwin", "Expected the Mac lab installation")
    require(native.PUBLIC_NATIVE_EXECUTION_ENABLED is False and
            native.EXPECTED_CA_BUNDLE_SHA256 is None, "Unexpected application settings")
    root = Path("/opt/homebrew/opt/openssl@3")
    flags = ["-I", root / "include", "-L", root / "lib", "-Wl,-rpath," + str(root / "lib")]
    try:
        data = x1["roots"]["installed"]()
    except (OSError, ValueError, RuntimeError) as exc:
        raise ValueError("ANCHOR_UNAVAILABLE") from exc
    # Only the dedicated CLI subprocess captures the preflight's human-readable output.
    with contextlib.redirect_stdout(io.StringIO()) if args.json_only else contextlib.nullcontext():
        try:
            pem = preflight(data, flags, target.anchor)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            raise ValueError("ANCHOR_UNAVAILABLE") from exc
    if not args.json_only:
        print("Starting separate one-time TLS handshake with", target.hostname, "using", group, flush=True)
    with tempfile.TemporaryDirectory(prefix="tls-x1-once-") as name:
        pin = destination(target.origin)
        exe = build(Path(name), pem, pin, flags, group)
        require(authorize_origin(target.origin) == target, "Authorization changed")
        report = once(exe, pin, group, anchor=target.anchor)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit("Stopped: " + str(exc))
