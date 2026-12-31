"""Build the Linux image's fixed CA bundle and native client. No network calls."""
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

import certifi


def build(source, output):
    output.mkdir(parents=True, exist_ok=True)
    bundle = output / "roots.pem"
    data = Path(certifi.where()).read_bytes().replace(b"\r\n", b"\n")
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+?)\n-----END CERTIFICATE-----", data)
    if not 1 <= len(blocks) <= 256 or len(blocks) != data.count(b"-----BEGIN CERTIFICATE-----"):
        raise ValueError("Unsupported CA inventory")
    roots = [hashlib.sha256(base64.b64decode(b"".join(b.splitlines()), validate=True)).hexdigest().upper()
             for b in blocks]
    if len(set(roots)) != len(roots):
        raise ValueError("Duplicate root")
    pem = b"".join(b"-----BEGIN CERTIFICATE-----\n" + b + b"\n-----END CERTIFICATE-----\n" for b in blocks)
    bundle.write_bytes(pem)
    digest = hashlib.sha256(pem).hexdigest()
    flags = ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-fstack-protector-strong",
             "-D_FORTIFY_SOURCE=2", "-Wl,-z,relro,-z,now",
             "-DTLS_LAB_PUBLIC_CA_BUNDLE=" + json.dumps(str(bundle.resolve())),
             "-DTLS_LAB_PUBLIC_CA_SHA256=" + json.dumps(digest)]
    common = [source / ("tls_public_" + name + ".c") for name in
              ("ca_store", "tls_client", "destination_policy")]
    check = output / "offline-check"
    subprocess.run([*flags, "-DTLS_LAB_ENABLE_PUBLIC_NATIVE=0", *common,
                    source / "tls_public_ca_store_check.c", "-lssl", "-lcrypto", "-o", check], check=True)
    verified = json.loads(subprocess.check_output([check], timeout=30))
    if (verified["certificate_count"] != len(roots) or verified["bundle_sha256"] != digest or
            verified["context_binding"] != "PASSED"):
        raise ValueError("CA preflight failed")
    check.unlink()
    subprocess.run([*flags, "-DTLS_LAB_ENABLE_PUBLIC_NATIVE=1", *common,
                    source / "tls_public_certificate_evidence.c", source / "tls_public_tls_probe.c",
                    "-lssl", "-lcrypto", "-o", output / "client"], check=True)
    (output / "roots.json").write_text(json.dumps({"digest": digest, "roots": roots}))
    print("Native CA store passed offline verification:", len(roots), "roots")


if __name__ == "__main__":
    build(Path(sys.argv[1]), Path(sys.argv[2]).resolve())
