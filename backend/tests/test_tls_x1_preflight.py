"""Synthetic selection tests. The real pins are checked by the local preflight."""
from pathlib import Path
import runpy
import ssl
import unittest
from unittest.mock import patch

tool = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/trust/check_x1.py"))
select = tool["select_x1"]
sha = tool["sha"]


class X1PreflightTests(unittest.TestCase):
    def setUp(self):
        self.pem = ssl.DER_cert_to_PEM_cert(b"fixture").encode()
        self.other = ssl.DER_cert_to_PEM_cert(b"other").encode()
        self.pins = dict(DER_SHA256=sha(b"fixture"), PEM_SHA256=sha(self.pem))

    def test_single_anchor_only(self):
        with patch.dict(select.__globals__, self.pins):
            self.assertEqual(select(self.other + self.pem), self.pem)

    def test_canonical_line_endings(self):
        with patch.dict(select.__globals__, self.pins):
            self.assertEqual(select(self.pem.replace(b"\n", b"\r\n")), self.pem)

    def test_duplicate_match_rejected(self):
        with patch.dict(select.__globals__, self.pins):
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                select(self.pem * 2)

    def test_no_fallback_to_unrelated_root(self):
        with self.assertRaisesRegex(ValueError, "absent"):
            select(self.other)

    def test_pem_digest_mismatch(self):
        with patch.dict(select.__globals__, dict(self.pins, PEM_SHA256="0" * 64)):
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                select(self.pem)

    def test_real_pin_values(self):
        self.assertEqual(tool["DER_SHA256"],
                         "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6")
        self.assertEqual(tool["PEM_SHA256"],
                         "22b557a27055b33606b6559f37703928d3e4ad79f110b407d04986e1843543d1")
