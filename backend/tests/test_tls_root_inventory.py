"""Offline tests with temporary, unrelated test certificates."""
import json
import io
from contextlib import redirect_stdout
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

tool = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/trust/compare_roots.py"))


class RootInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.folder = Path(tmp.name)
        openssl = "/opt/homebrew/opt/openssl@3/bin/openssl" if sys.platform == "darwin" else "openssl"
        def cert(name):
            return subprocess.run(
                [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt",
                 "ec_paramgen_curve:P-256", "-noenc", "-subj", "/CN=" + name,
                 "-keyout", str(cls.folder / (name + ".key")), "-days", "1"],
                check=True, capture_output=True, timeout=15).stdout
        cls.a, cls.b, cls.c = map(cert, ("A", "B", "C"))

    def test_both_directions(self):
        r = tool["compare"](self.a + self.b, self.b + self.c)
        self.assertEqual(r["shared_count"], 1)
        self.assertEqual([x["position"] for x in r["candidate_only"]], [1])
        self.assertEqual([x["position"] for x in r["reference_only"]], [2])

    def test_der_survives_formatting_and_order(self):
        r = tool["compare"](self.a + self.b, (self.b + self.a).replace(b"\n", b"\r\n"))
        self.assertEqual(r["shared_count"], 2)
        self.assertEqual(r["candidate_only"] + r["reference_only"], [])
        self.assertNotEqual(r["candidate_sha256"], r["reference_sha256"])

    def test_match_never_grants_trust(self):
        r = tool["compare"](self.a, self.a)
        self.assertEqual(r["trust_approval"], "NOT_ASSESSED")
        self.assertEqual(r["tls_server_purpose"], "NOT_ASSESSED")
        self.assertEqual(r["provenance"], "NOT_AUTHENTICATED")

    def test_duplicates(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            tool["inventory"](self.a * 2)

    def test_reject_partial_or_extra_data(self):
        for data in (b"", self.a[:-16], self.a + b"junk", b"junk" + self.a):
            with self.assertRaises(ValueError):
                tool["inventory"](data)

    def test_invalid_certificate(self):
        with self.assertRaises((ValueError, OSError)):
            tool["inventory"](b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n")

    def run_reference(self, digest):
        path = self.folder / "reference.pem"
        path.write_bytes(self.b)
        path.chmod(0o600)
        output = io.StringIO()
        with patch.object(sys, "argv", ["compare", "--reference", str(path), "--sha256", digest]), \
             patch.object(sys, "platform", "darwin"), redirect_stdout(output), \
             patch.dict(tool["main"].__globals__, installed=lambda: self.a):
            tool["main"]()
        return json.loads(output.getvalue())

    def test_wrong_reference_pin(self):
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.run_reference("0" * 64)

    def test_reference_pin(self):
        report = self.run_reference(tool["sha"](self.b))
        self.assertTrue(report["reference_pin_checked"])
        self.assertEqual(report["shared_count"], 0)


class CertificateDetailsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        folder = Path(tmp.name)
        cls.details = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                                         "scripts/trust/root_details.py"))
        cls.exe = folder / "details"
        cls.env = tool["builder"]["ENV"]
        cls.details["build"](cls.exe, cls.env)
        openssl = tool["OPENSSL"]
        def generate(args):
            return subprocess.run([openssl, *args], check=True, capture_output=True,
                                  timeout=15, env=cls.env).stdout
        common = ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                  "-noenc", "-subj"]
        cls.root = generate([*common, "/CN=Offline CA", "-x509", "-days", "2",
                             "-keyout", folder / "ca.key", "-set_serial", "12",
                             "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                             "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        (folder / "ca.pem").write_bytes(cls.root)
        generate([*common, "/CN=Child", "-keyout", folder / "child.key",
                  "-out", folder / "child.csr"])
        cls.child = generate(["x509", "-req", "-in", folder / "child.csr", "-CA",
                              folder / "ca.pem", "-CAkey", folder / "ca.key",
                              "-set_serial", "13", "-days", "1"])
        cls.der = generate(["x509", "-in", folder / "ca.pem", "-outform", "DER"])

    def read(self, data, now="2100-01-01T00:00:00Z"):
        return self.details["inspect"](self.exe, data, tool["sha"](data), now, self.env)

    def test_root_identity(self):
        result = self.read(self.der)
        self.assertEqual(result["subject"], "CN=Offline CA")
        self.assertEqual(result["serial_hex"], "0C")
        self.assertEqual(result["bits"], 256)
        self.assertEqual(result["path_length"], 1)
        self.assertEqual(result["key_usage"], ["keyCertSign", "cRLSign"])
        self.assertEqual(result["self_signature"], "VERIFIED")

    def test_dates(self):
        self.assertEqual(self.read(self.der)["validity"], "EXPIRED")
        self.assertEqual(self.read(self.der, "2000-01-01T00:00:00Z")["validity"], "NOT_YET_VALID")

    def test_self_issued_does_not_imply_verified(self):
        result = self.read(self.der[:-1] + bytes([self.der[-1] ^ 1]))
        self.assertTrue(result["self_issued"])
        self.assertEqual(result["self_signature"], "NOT_VERIFIED")

    def test_unbound_record_rejected(self):
        with self.assertRaisesRegex(ValueError, "fingerprint mismatch"):
            self.details["inspect"](self.exe, self.der, "0" * 64, "", self.env)

    def test_both_sides_remain_unapproved(self):
        report = tool["compare"](self.root, self.child)
        self.details["enrich"](report, self.root, self.child, tool["builder"], tool["PEM"])
        self.assertEqual(report["candidate_only"][0]["review"], "REVIEW_PROVENANCE")
        child = report["reference_only"][0]
        self.assertFalse(child["self_issued"])
        self.assertEqual(child["self_signature"], "NOT_APPLICABLE")
        self.assertEqual(child["review"], "REVIEW_SCOPE")
        self.assertEqual(report["trust_approval"], "NOT_ASSESSED")
