"""Offline X.509 chains and same-handshake evidence over memory BIOs only."""

import hashlib
import importlib.util
from app.services import tls_public_native_executor as public
from app.services.scan_budget import ScanBudget, ScanBudgetConfig, ScanBudgetExhausted
from app.security.destination_pinning import PinnedDestination
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

NATIVE = Path(__file__).resolve().parent / "native"


class OfflineExecutorTests(unittest.TestCase):
    @classmethod
    def command(cls, args):
        result = subprocess.run(args, capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace")[:1800])
        return result.stdout

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="tls-public-cert-evidence-")
        cls.addClassCleanup(temp.cleanup)
        cls.temp = Path(temp.name)
        cc = shutil.which("cc")
        if cc is None:
            raise RuntimeError("Native C compiler required")
        if sys.platform == "darwin":
            homebrew = Path("/opt/homebrew/opt/openssl@3")
            openssl = str(homebrew / "bin/openssl")
            flags = ["-I", str(homebrew / "include"), "-L", str(homebrew / "lib"),
                     "-Wl,-rpath," + str(homebrew / "lib"), "-lssl", "-lcrypto"]
        else:
            openssl = shutil.which("openssl")
            flags = shlex.split(subprocess.check_output(
                ["pkg-config", "--cflags", "--libs", "openssl"], text=True, timeout=10))
        if not openssl:
            raise RuntimeError("OpenSSL CLI required")

        def path(name, suffix):
            return str(cls.temp / (name + suffix))

        cls.command([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt",
                     "ec_paramgen_curve:P-256", "-noenc", "-days", "2",
                     "-subj", "/CN=Offline Root CA",
                     "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                     "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                     "-keyout", path("root", ".key"), "-out", path("root", ".pem")])

        for name, issuer, serial, subject, extensions in (
            ("intermediate", "root", "2", "Offline Intermediate CA",
             "basicConstraints=critical,CA:TRUE,pathlen:0\n"
             "keyUsage=critical,keyCertSign,cRLSign\n"),
            ("leaf", "intermediate", "3", "example.com",
             "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
             "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.com,DNS:www.example.com,DNS:missing.example.com,DNS:expired.example.com,DNS:untrusted.example.com,DNS:stall.example.com\n"),
        ):
            cls.command([openssl, "req", "-new", "-newkey", "ec", "-pkeyopt",
                         "ec_paramgen_curve:P-256", "-noenc", "-subj", "/CN=" + subject,
                         "-keyout", path(name, ".key"), "-out", path(name, ".csr")])
            (cls.temp / (name + ".ext")).write_text(extensions)
            cls.command([openssl, "x509", "-req", "-in", path(name, ".csr"),
                         "-CA", path(issuer, ".pem"), "-CAkey", path(issuer, ".key"),
                         "-set_serial", serial, "-days", "2", "-sha256",
                         "-extfile", path(name, ".ext"), "-out", path(name, ".pem")])

        cls.fingerprints = {
            name: hashlib.sha256(cls.command([openssl, "x509", "-in", path(name, ".pem"),
                                              "-outform", "DER"])).hexdigest().upper()
            for name in ("root", "intermediate", "leaf")
        }
        # Only the ephemeral server key remains for the memory-BIO handshake.
        (cls.temp / "root.key").unlink()
        (cls.temp / "intermediate.key").unlink()
        cls.exe = cls.temp / "tls_offline_executor_fixture"
        cls.digest = hashlib.sha256((cls.temp / "root.pem").read_bytes()).hexdigest()
        macros = [
            "-DTLS_LAB_ENABLE_PUBLIC_NATIVE=0",
            "-DTLS_LAB_PUBLIC_CA_BUNDLE=" + json.dumps(path("root", ".pem")),
            "-DTLS_LAB_PUBLIC_CA_SHA256=" + json.dumps(cls.digest),

            "-DTLS_LAB_TEST_ROOT=" + json.dumps(path("root", ".pem")),
            "-DTLS_LAB_TEST_INTERMEDIATE=" + json.dumps(path("intermediate", ".pem")),
            "-DTLS_LAB_TEST_LEAF=" + json.dumps(path("leaf", ".pem")),
            "-DTLS_LAB_TEST_LEAF_KEY=" + json.dumps(path("leaf", ".key")),
        ]
        cls.command([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic", "-O2",
                     *macros, str(NATIVE / "tls_public_ca_store.c"), str(NATIVE / "tls_public_tls_client.c"),
                     str(NATIVE / "tls_public_destination_policy.c"),
                     str(NATIVE / "tls_public_certificate_evidence.c"),
                     str(NATIVE / "tls_offline_executor_fixture.c"),
                     "-o", str(cls.exe), *flags])

        cls.exe.chmod(0o700)
        # Private module instance only. No changes to the application's imported
        # module, deployment binary, trust policy or network execution flags.
        spec = importlib.util.spec_from_file_location("_tls_fixture_executor", public.__file__)
        cls.lab = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = cls.lab
        cls.addClassCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(cls.lab)
        cls.lab.NATIVE_BINARY = cls.exe
        cls.lab.EXPECTED_CA_BUNDLE_SHA256 = cls.digest
        cls.lab.FIXED_EVIDENCE = dict(cls.lab.FIXED_EVIDENCE,
                                      source="NATIVE_MEMORY_TLS_FIXTURE",
                                      network_scope="OFFLINE_ONLY")
        cls.lab.PUBLIC_NATIVE_EXECUTION_ENABLED = True

    def execute(self, host="example.com", group="X25519", budget=None):
        target = PinnedDestination(host, "93.184.216.34")
        return self.lab.execute_public_native_probe(target, group, budget=budget or ScanBudget())

    def assert_success(self, group):
        budget = ScanBudget()
        result = self.execute(group=group, budget=budget)
        self.assertEqual(result.status, self.lab.PublicNativeStatus.COMPLETED)
        self.assertFalse(budget.snapshot().active)
        self.assertEqual(budget.snapshot().allocated_probes, 1)
        evidence = result.evidence
        self.assertEqual(evidence["network_scope"], "OFFLINE_ONLY")
        self.assertEqual(evidence["negotiated_group"].lower(), group.lower())
        self.assertEqual(evidence["ca_bundle_sha256"], self.digest)
        self.assertEqual(evidence["peer_signature_scheme"], "ecdsa_secp256r1_sha256")
        chains = evidence["certificate_evidence"]
        for key, names in (("peer_chain", ("leaf", "intermediate")),
                           ("verified_chain", ("leaf", "intermediate", "root"))):
            self.assertEqual([r["certificate"]["sha256_fingerprint"] for r in chains[key]],
                             [self.fingerprints[name] for name in names])

    def test_classical(self):
        self.assert_success("X25519")

    def test_hybrid(self):
        self.assert_success("X25519MLKEM768")

    def test_negative_certificates(self):
        for case in ("wrong", "missing", "untrusted", "expired"):
            with self.subTest(case=case):
                result = self.execute(case + ".example.com")
                self.assertEqual(result.status, self.lab.PublicNativeStatus.VERIFICATION_FAILED)
                self.assertIsNone(result.evidence)

    def test_stalled_handshake(self):
        budget = ScanBudget(ScanBudgetConfig(probe_timeout=0.5))
        result = self.execute("stall.example.com", budget=budget)
        self.assertEqual(result.status, self.lab.PublicNativeStatus.TIMEOUT)
        self.assertIsNone(result.evidence)
        self.assertFalse(budget.snapshot().active)

    def test_budget_exhaustion(self):
        budget = ScanBudget(ScanBudgetConfig(max_probes=1))
        self.assertEqual(self.execute(budget=budget).status, self.lab.PublicNativeStatus.COMPLETED)
        with self.assertRaises(ScanBudgetExhausted):
            self.execute(budget=budget)

    def test_fixture_evidence_is_rejected_by_public_parser(self):
        target = PinnedDestination("example.com", "93.184.216.34")
        result = public.run_bounded_process((str(self.exe), target.ip_address, target.hostname, "X25519"),
                                            timeout=5, max_output_bytes=262144)
        self.assertEqual(result.returncode, 0, result.stderr)
        with self.assertRaisesRegex(public.PublicNativeExecutionError, "EVIDENCE_BINDING_MISMATCH"):
            public.parse_public_native_output(result.stdout, target, "X25519", self.digest)
        self.assertFalse(public.PUBLIC_NATIVE_EXECUTION_ENABLED)
        self.assertEqual(public.execute_public_native_probe(target, "X25519", budget=ScanBudget()).status,
                         public.PublicNativeStatus.DISABLED)

    def test_output_limit(self):
        with self.assertRaises(public.ProcessOutputLimitError):
            public.run_bounded_process((str(self.exe), "93.184.216.34", "example.com", "X25519"),
                                       timeout=5, max_output_bytes=100)

    def test_malformed_evidence(self):
        result = public.run_bounded_process((str(self.exe), "93.184.216.34", "example.com", "X25519"),
                                            timeout=5, max_output_bytes=262144)
        self.assertEqual(result.returncode, 0)
        with self.assertRaises(self.lab.PublicNativeExecutionError):
            self.lab.parse_public_native_output(result.stdout[:100],
                PinnedDestination("example.com", "93.184.216.34"), "X25519", self.digest)
