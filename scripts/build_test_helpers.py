"""Compile the four loopback integration helpers into the local backend venv."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BACKEND = Path(__file__).resolve().parents[1] / "backend"
OPENSSL = Path("/opt/homebrew/opt/openssl@3")
TARGETS = (
    ("tls_certificate_probe", "tls_certificate_probe.c", ()),
    ("tls_authentication_probe", "tls_authentication_probe.c", ()),
    ("tls_metadata_probe", "tls_metadata_probe.c", ("-DTLS_LAB_ENABLE_PQC=0",)),
    ("tls_pqc_metadata_probe", "tls_metadata_probe.c", ("-DTLS_LAB_ENABLE_PQC=1",)),
)


def build(backend, openssl):
    sources = backend / "tests/native"
    venv = backend / ".venv"
    if not (venv / "pyvenv.cfg").is_file():
        raise RuntimeError("Create backend/.venv first")
    if not (openssl / "include/openssl/ssl.h").is_file():
        raise RuntimeError(f"OpenSSL headers missing under {openssl}")
    output = venv / "native-bin"
    if output.is_symlink():
        raise RuntimeError("Refusing a symlink for native-bin")
    output.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as temp:
        for name, source, flags in TARGETS:
            print(f"Building {name} from {source}", flush=True)
            binary = Path(temp) / name
            subprocess.run([
                "/usr/bin/cc", "-std=gnu11", "-O2", "-Wall", "-Wextra",
                "-D_DARWIN_C_SOURCE", *flags, "-I", openssl / "include",
                sources / source, "-L", openssl / "lib",
                "-Wl,-rpath," + str(openssl / "lib"),
                "-lssl", "-lcrypto", "-o", binary,
            ], check=True, timeout=90)
            binary.chmod(0o700)
        for name, _, _ in TARGETS:
            os.replace(Path(temp) / name, output / name)
    print("Built 4 native test helpers in backend/.venv/native-bin")


if __name__ == "__main__":
    try:
        build(BACKEND, OPENSSL)
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit("Test helper build stopped: " + str(exc))
