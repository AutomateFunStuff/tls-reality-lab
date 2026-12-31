"""Offline policy, API, and per-root trust tests. No destination is contacted."""
import json
import os
from pathlib import Path
import runpy
import ssl
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.api import x1_local as api
from app.security import tls_origin_policy as policy
from app.security.tls_anchor_pins import PINS

BASE = Path(__file__).resolve().parents[2]
client = runpy.run_path(str(BASE / "scripts/trust/x1_handshake.py"))
fixture = runpy.run_path(str(Path(__file__).with_name("test_tls_x1_api.py")))["fixture"]
SITE = "https://lab.example.org"
NAME = "GTS Root R1"


class SiteAnchors(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name) / "authorized-origin.txt"
        self.file.write_text(f"{SITE} {NAME}\nhttps://other.example.org ISRG Root X2\n")
        self.file.chmod(0o600)
        self.enterContext(patch.object(policy, "ORIGIN_FILE", self.file))

    def test_multiple_exact(self):
        self.assertEqual(policy.authorize_origin(SITE + ":443/").anchor, NAME)
        self.assertEqual(policy.authorize_origin("https://other.example.org").anchor, "ISRG Root X2")
        with self.assertRaises(ValueError):
            policy.authorize_origin("https://sub.lab.example.org")

    def test_bad_rows_invalidate_whole_file(self):
        for row in (SITE + " ISRG Root X2", "https://example.org Unknown",
                    "https://example.org", "https://example.org/ ISRG Root X1",
                    policy.X1_ORIGIN + " " + NAME, "https://*.example.org " + NAME, ""):
            with self.subTest(row=row):
                self.file.write_text(f"{SITE} {NAME}\n{row}\n")
                with self.assertRaises(ValueError):
                    policy.authorize_origin(SITE)
                self.assertEqual(policy.authorize_origin(policy.X1_ORIGIN).anchor, policy.X1_ANCHOR)

    def test_entry_limit(self):
        self.file.write_text("".join(f"https://test{i}.example.org {NAME}\n" for i in range(17)))
        self.assertEqual(policy.configured_origins(), {})

    def test_symlink_rejected(self):
        moved = self.file.rename(self.file.with_name("real"))
        self.file.symlink_to(moved)
        self.assertEqual(policy.configured_origins(), {})

    def test_pins_match_existing_x1(self):
        self.assertEqual(PINS[policy.X1_ANCHOR], (client["x1"]["DER_SHA256"], client["x1"]["PEM_SHA256"]))
        self.assertEqual(len(set(PINS.values())), len(PINS))

    def test_selected_root_only(self):
        pem = ssl.DER_cert_to_PEM_cert(b"fixture").encode()
        other = ssl.DER_cert_to_PEM_cert(b"other").encode()
        sha = client["x1"]["sha"]
        select = client["select_pinned"]
        with patch.dict(select.__globals__, PINS={NAME: (sha(b"fixture"), sha(pem))}):
            self.assertEqual(select(other + pem, NAME), pem)
            for data in (other, pem * 2):
                with self.assertRaises(ValueError):
                    select(data, NAME)

    def post(self, mode):
        with patch.dict(os.environ, TLS_LAB_X1_LIVE="1"):
            app = api.create_app()
        with TestClient(app, base_url="http://127.0.0.1:8011", client=("127.0.0.1", 12345)) as test:
            return test.post("/api/tls/handshake", json={"url": SITE, "mode": mode})

    def test_preview_has_no_subprocess(self):
        with patch.object(api, "run_bounded_process") as process:
            result = self.post("preview").json()
            self.assertEqual(result["anchor"], NAME)
            self.assertFalse(result["dns_performed"])
            self.assertFalse(result["handshake_performed"])
            process.assert_not_called()

    def test_custom_anchor_binds_both_label_and_fingerprint(self):
        record = fixture(hostname="lab.example.org", anchor=NAME)
        body = json.loads(record.stdout)
        with patch.object(api, "run_bounded_process", return_value=record):
            self.assertEqual(self.post("classical").status_code, 502)
            body["verified_chain"][-1]["sha256_fingerprint"] = PINS[NAME][0].upper()
            record.stdout = json.dumps(body).encode()
            self.assertEqual(self.post("classical").status_code, 200)
            body["anchor"] = "ISRG Root X1"
            record.stdout = json.dumps(body).encode()
            self.assertEqual(self.post("classical").status_code, 502)

    def test_no_retry_or_raw_stderr_in_error(self):
        for reason, code in (("VERIFICATION_FAILED", "CERTIFICATE_VERIFICATION_FAILED"),
                             ("ANCHOR_UNAVAILABLE", "ANCHOR_UNAVAILABLE"),
                             ("private diagnostic", "HANDSHAKE_NOT_CONFIRMED")):
            failed = SimpleNamespace(returncode=1, stdout=b"", stderr=f"Stopped: {reason}\n".encode())
            with patch.object(api, "run_bounded_process", return_value=failed) as process:
                self.assertEqual(self.post("classical").json(), {"detail": code})
                process.assert_called_once()
