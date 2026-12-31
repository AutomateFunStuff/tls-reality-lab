"""Offline native public process entrypoint integration."""

from pathlib import Path
import shutil
import shlex
import subprocess
import sys
import tempfile
import unittest

NATIVE = Path(__file__).resolve().parent / "native"


class NativePublicProbeIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="tls-public-probe-")
        cls.addClassCleanup(temp.cleanup)
        cls.exe = Path(temp.name) / "tls_public_tls_probe"
        compiler = shutil.which("cc")
        if compiler is None:
            raise RuntimeError("C compiler required")
        if sys.platform == "darwin":
            root = Path("/opt/homebrew/opt/openssl@3")
            include = ["-I", str(root / "include")]
            libs = ["-L", str(root / "lib"), "-Wl,-rpath," + str(root / "lib"),
                    "-lssl", "-lcrypto"]
        else:
            include = shlex.split(subprocess.check_output(
                ["pkg-config", "--cflags", "openssl"], text=True, timeout=10))
            libs = shlex.split(subprocess.check_output(
                ["pkg-config", "--libs", "openssl"], text=True, timeout=10))
        strict = [compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic", "-O2", *include]
        # Enabled entrypoint is compile-checked, never linked or executed.
        subprocess.run(strict + ["-DTLS_LAB_ENABLE_PUBLIC_NATIVE=1", "-c",
            str(NATIVE / "tls_public_tls_probe.c"), "-o", str(Path(temp.name) / "enabled.o")],
            check=True, capture_output=True, timeout=30)
        sources = [str(NATIVE / (name + ".c")) for name in (
            "tls_public_tls_probe", "tls_public_tls_client",
            "tls_public_certificate_evidence", "tls_public_destination_policy", "tls_public_ca_store")]
        subprocess.run(strict + sources + ["-o", str(cls.exe)] + libs,
                       check=True, capture_output=True, timeout=30)

    def reject(self, args, reason):
        result = subprocess.run([str(self.exe), *args], capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=3, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, (reason + "\n").encode())

    def test_ipv4_and_ipv6_disabled(self):
        for ip in ("93.184.216.34", "2606:4700::1111"):
            with self.subTest(ip=ip):
                self.reject((ip, "example.com", "X25519"), "PUBLIC_EXECUTION_DISABLED")

    def test_invalid_destination_rejected(self):
        for ip in ("127.0.0.1", "::1", "169.254.169.254"):
            with self.subTest(ip=ip):
                self.reject((ip, "example.com", "X25519"), "DESTINATION_POLICY_REJECTED")

    def test_invalid_group_rejected(self):
        self.reject(("93.184.216.34", "example.com", "X25519:secp256r1"),
                    "GROUP_NOT_APPROVED")

    def test_no_runtime_override(self):
        base = ("93.184.216.34", "example.com", "X25519")
        for extra in ("443", "/tmp/ca.pem", "--enable-public"):
            with self.subTest(extra=extra):
                self.reject((*base, extra), "INVALID_ARGUMENT_COUNT")


if __name__ == "__main__":
    unittest.main()
