"""Offline preflight for one ISRG Root X1 TLS test anchor. No runtime changes."""
import base64
from pathlib import Path
import runpy
import ssl
import subprocess
import sys
import tempfile

roots = runpy.run_path(str(Path(__file__).with_name("compare_roots.py")))
builder = roots["builder"]
require = builder["require"]
sha = builder["sha"]

# Self-signed ISRG Root X1, independently compared against both sources:
# https://letsencrypt.org/documents/isrg-cp-cps-v6.3/
# https://chromium.googlesource.com/chromium/src/+/d4dd161597af441d1f7b6bf27494873a877cdc31/net/data/ssl/chrome_root_store/root_store.textproto
DER_SHA256 = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"
# Derived locally from that exact DER with 64-column base64 and LF endings.
PEM_SHA256 = "22b557a27055b33606b6559f37703928d3e4ad79f110b407d04986e1843543d1"


def select_x1(data):
    # Production input is the byte-checked installed candidate, never a URL.
    selected = None
    for match in roots["PEM"].finditer(data):
        der = base64.b64decode(b"".join(match[1].splitlines()), validate=True)
        if sha(der) == DER_SHA256:
            require(selected is None, "Duplicate ISRG Root X1")
            selected = ssl.DER_cert_to_PEM_cert(der).encode("ascii")
    require(selected is not None, "Pinned ISRG Root X1 absent")
    require(sha(selected) == PEM_SHA256, "Canonical X1 PEM digest mismatch")
    return selected


def check(data, flags):
    pem = select_x1(data)
    # OpenSSL verifies the root's signature and current validity in isolation.
    # Server purpose and hostname apply to the endpoint leaf in the actual handshake.
    # The only trusted input and the only certificate being checked are identical.
    with tempfile.TemporaryDirectory(prefix="tls-x1-") as folder:
        path = Path(folder) / "x1.pem"
        path.write_bytes(pem)
        path.chmod(0o600)
        builder["run"]([roots["OPENSSL"], "verify", "-trusted", path,
                        "-check_ss_sig", path])
        roles = builder["run"]([roots["OPENSSL"], "x509", "-in", path, "-noout", "-purpose"])
        require("SSL server CA : Yes" in roles.splitlines(), "TLS server CA role not confirmed")
        builder["verify"](pem, 1, flags, installed=path)
    print("ISRG Root X1 DER SHA-256:", DER_SHA256)
    print("Single-anchor preflight PASSED | public execution DISABLED")
    print("No persistent trust changes. Endpoint authentication not tested.")


def main():
    require(sys.platform == "darwin", "Expected the macOS candidate installation")
    root = Path("/opt/homebrew/opt/openssl@3")
    check(roots["installed"](), ["-I", root / "include", "-L", root / "lib",
                                "-Wl,-rpath," + str(root / "lib")])


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit("Stopped: " + str(exc))
