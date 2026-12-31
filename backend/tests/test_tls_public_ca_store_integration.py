"""Native offline trust-store and certificate path verification tests.

All fixture keys and certificates are generated locally in a temporary directory.
No real endpoint, DNS request, external trust store or user-supplied key is used.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

NATIVE = Path(__file__).resolve().parent / "native"


class PublicCAStoreTests(unittest.TestCase):
    @classmethod
    def run_command(cls, command):
        return subprocess.run(command, check=True, capture_output=True,
                              stdin=subprocess.DEVNULL, timeout=30)

    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("cc")
        if compiler is None:
            raise RuntimeError("C compiler required")
        temp = tempfile.TemporaryDirectory(prefix="tls-public-ca-")
        cls.addClassCleanup(temp.cleanup)
        cls.temp = Path(temp.name)
        cls.bundle = cls.temp / "approved-bundle.pem"
        cls.leaf = cls.temp / "leaf.pem"

        if sys.platform == "darwin":
            root = Path("/opt/homebrew/opt/openssl@3")
            cls.openssl = str(root / "bin/openssl")
            cls.include = ["-I", str(root / "include")]
            cls.libs = ["-L", str(root / "lib"), "-Wl,-rpath," + str(root / "lib"),
                        "-lssl", "-lcrypto"]
        else:
            cls.openssl = shutil.which("openssl")
            cls.include = shlex.split(subprocess.check_output(
                ["pkg-config", "--cflags", "openssl"], text=True, timeout=10))
            cls.libs = shlex.split(subprocess.check_output(
                ["pkg-config", "--libs", "openssl"], text=True, timeout=10))
        if not cls.openssl:
            raise RuntimeError("OpenSSL CLI required")

        cls.strict = [compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                      "-pedantic", "-O2", *cls.include]
        for name in ("root", "other"):
            cls.run_command([cls.openssl, "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "2",
                "-subj", "/CN=TLS Reality Lab Offline " + name,
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", str(cls.temp / (name + ".key")),
                "-out", str(cls.temp / (name + ".pem"))])

        csr = cls.temp / "leaf.csr"
        cls.run_command([cls.openssl, "req", "-new", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
            "-subj", "/CN=example.com", "-keyout", str(cls.temp / "leaf.key"),
            "-out", str(csr)])
        extensions = cls.temp / "leaf.ext"
        extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                              "keyUsage=critical,digitalSignature\n"
                              "extendedKeyUsage=serverAuth\n"
                              "subjectAltName=DNS:example.com\n")
        cls.run_command([cls.openssl, "x509", "-req", "-in", str(csr),
            "-CA", str(cls.temp / "root.pem"), "-CAkey", str(cls.temp / "root.key"),
            "-set_serial", "2", "-days", "2", "-sha256", "-extfile", str(extensions),
            "-out", str(cls.leaf)])

        cls.root_pem = (cls.temp / "root.pem").read_bytes()
        cls.other_pem = (cls.temp / "other.pem").read_bytes()
        cls.leaf_pem = cls.leaf.read_bytes()
        # Private keys are no longer needed; remove them before loader tests.
        for path in cls.temp.glob("*.key"):
            path.unlink()

        cls.common = []
        for name in ("tls_public_tls_client", "tls_public_destination_policy",
                     "tls_public_ca_store_check"):
            obj = cls.temp / (name + ".o")
            macros = ['-DTLS_LAB_TEST_LEAF=' + json.dumps(str(cls.leaf))] if name.endswith("_check") else []
            cls.run_command(cls.strict + macros + ["-c", str(NATIVE / (name + ".c")),
                                                  "-o", str(obj)])
            cls.common.append(str(obj))
        cls.binaries = {}

    def clear_bundle(self):
        if self.bundle.is_symlink() or self.bundle.is_file() or self.bundle.exists():
            if self.bundle.is_dir() and not self.bundle.is_symlink():
                self.bundle.rmdir()
            else:
                self.bundle.unlink()

    def setUp(self):
        self.clear_bundle()
        self.addCleanup(self.clear_bundle)

    def binary_for(self, digest):
        if digest not in self.binaries:
            name = "unconfigured" if digest is None else digest
            obj = self.temp / (name + ".o")
            exe = self.temp / (name + ".bin")
            macros = [] if digest is None else [
                "-DTLS_LAB_PUBLIC_CA_BUNDLE=" + json.dumps(str(self.bundle)),
                "-DTLS_LAB_PUBLIC_CA_SHA256=" + json.dumps(digest),
            ]
            self.run_command(self.strict + macros + ["-c", str(NATIVE / "tls_public_ca_store.c"),
                                                       "-o", str(obj)])
            self.run_command([self.strict[0], str(obj), *self.common, *self.libs, "-o", str(exe)])
            self.binaries[digest] = exe
        return self.binaries[digest]

    def write_bundle(self, content):
        self.bundle.write_bytes(content)
        self.bundle.chmod(0o600)
        return hashlib.sha256(content).hexdigest()

    def run_binary(self, digest, *args):
        return subprocess.run([str(self.binary_for(digest)), *args],
                              capture_output=True, stdin=subprocess.DEVNULL,
                              timeout=5, check=False)

    def assert_rejected(self, digest, reason, *args):
        result = self.run_binary(digest, *args)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, (reason + "\n").encode())

    def assert_loaded(self, digest, count, verification="NOT_ASSESSED", *args):
        result = self.run_binary(digest, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), {
            "source": "NATIVE_CA_STORE", "network_scope": "OFFLINE_ONLY",
            "public_execution": "DISABLED", "bundle_sha256": digest,
            "bundle_bytes": self.bundle.stat().st_size, "certificate_count": count,
            "context_binding": "PASSED", "fixture_verification": verification,
        })

    def test_unconfigured_rejected(self):
        self.assert_rejected(None, "CA_POLICY_UNCONFIGURED")

    def test_no_runtime_path_override(self):
        self.assert_rejected(None, "INVALID_ARGUMENT_COUNT", str(self.bundle))

    def test_missing_file(self):
        self.assert_rejected(hashlib.sha256(self.root_pem).hexdigest(), "CA_FILE_REJECTED")

    def test_valid_root(self):
        digest = self.write_bundle(self.root_pem)
        self.assert_loaded(digest, 1)

    def test_multi_root_bundle(self):
        digest = self.write_bundle(self.root_pem + b"\n" + self.other_pem)
        self.assert_loaded(digest, 2)

    def test_trusted_leaf(self):
        digest = self.write_bundle(self.root_pem)
        self.assert_loaded(digest, 1, "VERIFIED", "--verify-fixture")

    def test_untrusted_leaf(self):
        digest = self.write_bundle(self.other_pem)
        self.assert_loaded(digest, 1, "REJECTED", "--verify-fixture")

    def test_wrong_hostname(self):
        digest = self.write_bundle(self.root_pem)
        self.assert_loaded(digest, 1, "REJECTED", "--verify-wrong-host")

    def test_digest_changed(self):
        self.write_bundle(self.other_pem)
        self.assert_rejected(hashlib.sha256(self.root_pem).hexdigest(), "CA_DIGEST_MISMATCH")

    def test_invalid_digest_configuration(self):
        self.write_bundle(self.root_pem)
        self.assert_rejected("bad-digest", "CA_POLICY_UNCONFIGURED")

    def test_symlink_rejected(self):
        self.bundle.symlink_to(self.temp / "root.pem")
        self.assert_rejected(hashlib.sha256(self.root_pem).hexdigest(), "CA_FILE_REJECTED")

    def test_writable_by_others_rejected(self):
        digest = self.write_bundle(self.root_pem)
        for mode in (0o660, 0o606):
            with self.subTest(mode=mode):
                self.bundle.chmod(mode)
                self.assert_rejected(digest, "CA_FILE_REJECTED")

    def test_nonregular_file_rejected(self):
        self.bundle.mkdir()
        self.assert_rejected(hashlib.sha256(self.root_pem).hexdigest(), "CA_FILE_REJECTED")

    def test_fifo_rejected_without_hanging(self):
        os.mkfifo(self.bundle, 0o600)
        self.assert_rejected(hashlib.sha256(self.root_pem).hexdigest(), "CA_FILE_REJECTED")

    def test_empty_and_oversized_bundle(self):
        for data in (b"", b"x" * (1024 * 1024 + 1)):
            with self.subTest(length=len(data)):
                self.write_bundle(data)
                self.assert_rejected(hashlib.sha256(self.root_pem).hexdigest(), "CA_SIZE_REJECTED")

    def test_duplicate_root(self):
        digest = self.write_bundle(self.root_pem + self.root_pem)
        self.assert_rejected(digest, "CA_DUPLICATE_ANCHOR")

    def test_leaf_cannot_be_anchor(self):
        digest = self.write_bundle(self.leaf_pem)
        self.assert_rejected(digest, "CA_INVALID_ANCHOR")

    def test_malformed_and_non_certificate_pem(self):
        for data in (
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            self.root_pem + b"unexpected text\n",
            self.root_pem + b"\x00",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ):
            with self.subTest(size=len(data)):
                digest = self.write_bundle(data)
                self.assert_rejected(digest, "CA_INVALID_PEM")

    def test_certificate_with_trailing_der_rejected(self):
        lines = self.root_pem.splitlines()
        der = base64.b64decode(b"".join(lines[1:-1]))
        block = (b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der + b"extra") +
                 b"-----END CERTIFICATE-----\n")
        digest = self.write_bundle(block)
        self.assert_rejected(digest, "CA_INVALID_PEM")


if __name__ == "__main__":
    unittest.main()
