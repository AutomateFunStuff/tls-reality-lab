"""Compile and validate native TLS 1.3 configuration, entirely offline."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

NATIVE = Path(__file__).resolve().parent / "native"
IPV4 = "93.184.216.34"
IPV6 = "2606:4700::1111"
HOST = "example.com"


class NativePublicTLSClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("cc")
        if compiler is None:
            raise RuntimeError("C compiler required.")
        temp = tempfile.TemporaryDirectory(prefix="tls-public-client-")
        cls.addClassCleanup(temp.cleanup)
        cls.binary = Path(temp.name) / "tls_public_tls_client_check"

        if sys.platform == "darwin":
            root = Path("/opt/homebrew/opt/openssl@3")
            if not (root / "include/openssl/ssl.h").is_file():
                raise RuntimeError("Expected Apple Silicon Homebrew OpenSSL headers.")
            flags = [
                "-I", str(root / "include"), "-L", str(root / "lib"),
                "-Wl,-rpath," + str(root / "lib"), "-lssl", "-lcrypto",
            ]
            include = ["-I", str(root / "include")]
        else:
            import shlex
            flags = shlex.split(subprocess.check_output(
                ["pkg-config", "--cflags", "--libs", "openssl"], text=True, timeout=10
            ))
            include = shlex.split(subprocess.check_output(
                ["pkg-config", "--cflags", "openssl"], text=True, timeout=10
            ))

        strict = [compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic", "-O2"]
        # Compile enabled branch to an object for compiler checks only. It is
        # not linked into the executable or launched by these tests.
        subprocess.run(strict + include + [
            "-DTLS_LAB_ENABLE_PUBLIC_NATIVE=1", "-c",
            str(NATIVE / "tls_public_tls_client.c"),
            "-o", str(Path(temp.name) / "enabled_compile_check.o"),
        ], check=True, capture_output=True, timeout=30)
        subprocess.run(strict + [
            str(NATIVE / "tls_public_tls_client.c"),
            str(NATIVE / "tls_public_destination_policy.c"),
            str(NATIVE / "tls_public_tls_client_check.c"),
            "-o", str(cls.binary),
        ] + flags, check=True, capture_output=True, timeout=30)

    def run_check(self, *args):
        return subprocess.run([str(self.binary), *args],
                              capture_output=True, stdin=subprocess.DEVNULL,
                              check=False, timeout=5)

    def assert_config(self, ip, hostname, group):
        result = self.run_check(ip, hostname, group)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), {
            "source": "NATIVE_OPENSSL_CONTEXT",
            "network_scope": "OFFLINE_ONLY",
            "public_execution": "DISABLED",
            "status": "CONFIGURATION_VALIDATED",
            "handshake_completed": False,
            "certificate_verification": "NOT_ASSESSED",
        })

    def test_linked_runtime(self):
        result = self.run_check("--runtime")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        report = json.loads(result.stdout)
        self.assertEqual(report["network_scope"], "OFFLINE_ONLY")
        self.assertEqual(report["public_execution"], "DISABLED")
        for field in ("header_version", "runtime_version"):
            version = tuple(int(n) for n in report[field].split(".")[:2])
            self.assertGreaterEqual(version, (3, 5))
        self.assertEqual(report["header_version"], report["runtime_version"])

    def test_ipv4_x25519(self):
        self.assert_config(IPV4, HOST, "X25519")

    def test_ipv6_x25519(self):
        self.assert_config(IPV6, HOST, "X25519")

    def test_p256(self):
        self.assert_config(IPV4, HOST, "secp256r1")

    def test_p384(self):
        self.assert_config(IPV4, HOST, "secp384r1")

    def test_hybrid_group(self):
        self.assert_config(IPV4, HOST, "X25519MLKEM768")

    def test_rejected_destinations(self):
        for ip, hostname in (
            ("127.0.0.1", HOST), ("::1", HOST), ("169.254.169.254", HOST),
            (IPV4, "localhost"), (IPV4, "a.internal"),
            (IPV4, "https://example.com"), (IPV4, "EXAMPLE.COM"),
        ):
            with self.subTest(ip=ip, hostname=hostname):
                result = self.run_check(ip, hostname, "X25519")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr, b"DESTINATION_POLICY_REJECTED\n")

    def test_rejected_group_arguments(self):
        for group in ("", "x25519", "P-256", "X25519:secp256r1",
                      "-groups", "DEFAULT", "unknown", "X25519\n"):
            with self.subTest(group=group):
                result = self.run_check(IPV4, HOST, group)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr, b"GROUP_NOT_APPROVED\n")

    def test_no_port_ca_path_or_runtime_enable_argument(self):
        for args in ((), (IPV4, HOST), (IPV4, HOST, "X25519", "443"),
                     (IPV4, HOST, "X25519", "/tmp/ca.pem"),
                     (IPV4, HOST, "X25519", "--enable-public")):
            with self.subTest(args=args):
                result = self.run_check(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr, b"INVALID_ARGUMENT_COUNT\n")


if __name__ == "__main__":
    unittest.main()
