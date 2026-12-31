"""Local API release invariants. No outside network or real authorization file."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.api import x1_local
from app.security import tls_origin_policy as policy


class ReleaseBoundaryTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.file = Path(folder) / "authorized-origin.txt"
        self.file.write_text("https://valid.x2.test-certs.letsencrypt.org ISRG Root X2\n")
        self.file.chmod(0o600)
        self.enterContext(patch.object(policy, "ORIGIN_FILE", self.file))
        self.execute = self.enterContext(patch.object(x1_local, "execute"))
        self.addCleanup(self.execute.assert_not_called)
        with patch.dict(os.environ, TLS_LAB_X1_LIVE="0"):
            service = x1_local.create_app()
        self.client = self.enterContext(TestClient(service, base_url="http://127.0.0.1:8011",
                                                   client=("127.0.0.1", 34567)))

    def post(self, **values):
        response = self.client.post("/api/tls/handshake", json=values)
        self.assertEqual(response.headers.get("cache-control"), "no-store")
        return response

    def test_live_off_for_both_groups(self):
        for mode in ("classical", "hybrid"):
            result = self.post(url=policy.X1_ORIGIN, mode=mode)
            self.assertEqual(result.status_code, 403)
            self.assertEqual(result.json(), {"detail": "LIVE_DISABLED"})

    def test_client_cannot_override_root(self):
        result = self.post(url=policy.X1_ORIGIN, mode="preview", anchor="ISRG Root X2")
        self.assertEqual(result.status_code, 422)

    def test_origin_removal_applies_immediately(self):
        site = "https://valid.x2.test-certs.letsencrypt.org"
        self.assertEqual(self.post(url=site).json()["anchor"], "ISRG Root X2")
        self.file.unlink()
        self.assertEqual(self.post(url=site).status_code, 403)
        self.assertEqual(self.post(url=policy.X1_ORIGIN).json()["anchor"], "ISRG Root X1")
