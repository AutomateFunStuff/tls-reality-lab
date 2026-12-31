"""Offline X.509 chains and same-handshake evidence over memory BIOs only."""

import hashlib
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

NATIVE = Path(__file__).resolve().parent / "native"


class PublicCertificateEvidenceTests(unittest.TestCase):
    @classmethod
    def command(cls, args):
        return subprocess.run(args, check=True, capture_output=True,
                             stdin=subprocess.DEVNULL, timeout=30).stdout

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
             "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.com,DNS:www.example.com\n"),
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
        cls.exe = cls.temp / "tls_public_certificate_evidence_check"
        macros = [
            "-DTLS_LAB_TEST_ROOT=" + json.dumps(path("root", ".pem")),
            "-DTLS_LAB_TEST_INTERMEDIATE=" + json.dumps(path("intermediate", ".pem")),
            "-DTLS_LAB_TEST_LEAF=" + json.dumps(path("leaf", ".pem")),
            "-DTLS_LAB_TEST_LEAF_KEY=" + json.dumps(path("leaf", ".key")),
        ]
        cls.command([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic", "-O2",
                     *macros, str(NATIVE / "tls_public_tls_client.c"),
                     str(NATIVE / "tls_public_destination_policy.c"),
                     str(NATIVE / "tls_public_certificate_evidence.c"),
                     str(NATIVE / "tls_public_certificate_evidence_check.c"),
                     "-o", str(cls.exe), *flags])

    def run_native(self, *args):
        return subprocess.run([str(self.exe), *args], capture_output=True,
                              stdin=subprocess.DEVNULL, timeout=5, check=False)

    @staticmethod
    def fingerprint(record):
        return record["certificate"]["sha256_fingerprint"]

    def read_valid(self, mode="--valid"):
        result = self.run_native(mode)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertLessEqual(len(result.stdout), 262144)
        evidence = json.loads(result.stdout)
        self.assertEqual(set(evidence), {
            "source", "evidence_semantics", "peer_chain_length", "verified_chain_length",
            "leaf_certificate", "peer_chain", "verified_chain",
        })
        return evidence

    def assert_rejected(self, mode, reason):
        result = self.run_native(mode)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, (reason + "\n").encode())

    def test_peer_chain_does_not_invent_root(self):
        evidence = self.read_valid()
        self.assertEqual(evidence["source"], "NATIVE_X509_CHAIN_METADATA")
        self.assertEqual(evidence["evidence_semantics"], "CHAIN_METADATA_ONLY")
        self.assertEqual(evidence["peer_chain_length"], 2)
        self.assertEqual([self.fingerprint(r) for r in evidence["peer_chain"]],
                         [self.fingerprints["leaf"], self.fingerprints["intermediate"]])

    def test_verified_chain_includes_root(self):
        evidence = self.read_valid()
        self.assertEqual(evidence["verified_chain_length"], 3)
        self.assertEqual([self.fingerprint(r) for r in evidence["verified_chain"]],
                         [self.fingerprints[n] for n in ("leaf", "intermediate", "root")])

    def test_leaf_identity_and_metadata(self):
        evidence = self.read_valid()
        leaf = evidence["leaf_certificate"]
        self.assertEqual(leaf, evidence["peer_chain"][0])
        self.assertEqual(leaf, evidence["verified_chain"][0])
        self.assertEqual(self.fingerprint(leaf), self.fingerprints["leaf"])
        metadata = leaf["certificate"]
        self.assertEqual(set(metadata), {
            "version", "subject", "issuer", "common_name", "serial_number",
            "sha256_fingerprint", "not_before", "not_after", "public_key_algorithm",
            "public_key_bits", "public_key_security_bits", "public_key_curve",
            "signature_algorithm", "dns_sans", "ip_sans",
        })
        self.assertEqual(metadata["common_name"], "example.com")
        self.assertEqual(set(metadata["dns_sans"]), {"example.com", "www.example.com"})
        self.assertEqual(metadata["public_key_algorithm"], "1.2.840.10045.2.1")

    def test_certificate_extensions(self):
        evidence = self.read_valid()
        leaf = evidence["leaf_certificate"]["extensions"]
        intermediate = evidence["verified_chain"][1]["extensions"]
        root = evidence["verified_chain"][2]["extensions"]
        self.assertFalse(leaf["basic_constraints_ca"])
        self.assertTrue(leaf["digital_signature"])
        self.assertFalse(leaf["key_cert_sign"])
        self.assertEqual(leaf["extended_key_usage_oids"], ["1.3.6.1.5.5.7.3.1"])
        for ca in (intermediate, root):
            self.assertTrue(ca["basic_constraints_ca"])
            self.assertTrue(ca["key_cert_sign"])
            self.assertTrue(ca["crl_sign"])
        self.assertEqual(intermediate["path_length_constraint"], 0)
        self.assertEqual(root["path_length_constraint"], 1)

    def test_memory_bio_same_handshake_evidence(self):
        evidence = self.read_valid("--memory-handshake")
        self.assertEqual(evidence, self.read_valid())

    def test_combined_session(self):
        result = self.run_native("--unified")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        report = json.loads(result.stdout)
        self.assertEqual(report["network_scope"], "OFFLINE_ONLY")
        self.assertEqual(report["negotiated_protocol"], "TLSv1.3")
        self.assertEqual(report["negotiated_group"].lower(), "x25519")
        self.assertTrue(report["peer_signature_scheme"])
        self.assertEqual(report["certificate_evidence"], self.read_valid())
        from app.services.tls_public_chains import validate_chains
        validate_chains(report)

    def test_wrong_hostname_rejected(self):
        self.assert_rejected("--wrong-host", "FIXTURE_VERIFICATION_FAILED")

    def test_untrusted_chain_rejected(self):
        self.assert_rejected("--untrusted", "FIXTURE_VERIFICATION_FAILED")

    def test_duplicate_chain_certificate_rejected(self):
        self.assert_rejected("--duplicate-peer", "CERTIFICATE_EVIDENCE_REJECTED")

    def test_chain_leaf_mismatch_rejected(self):
        for mode in ("--swapped-peer", "--swapped-verified"):
            with self.subTest(mode=mode):
                self.assert_rejected(mode, "CERTIFICATE_EVIDENCE_REJECTED")

    def test_oversized_chain_rejected(self):
        self.assert_rejected("--oversized-peer", "CERTIFICATE_EVIDENCE_REJECTED")

    def test_unverified_ssl_rejected(self):
        self.assert_rejected("--unverified-ssl", "UNVERIFIED_SSL_REJECTED")

    def test_no_runtime_file_argument(self):
        self.assert_rejected("/tmp/file.pem", "INVALID_MODE")


if __name__ == "__main__":
    unittest.main()
