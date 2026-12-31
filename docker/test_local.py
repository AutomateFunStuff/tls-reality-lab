"""Test with the image's actual root inventory and API. No public network."""
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from app.api import container_local as lab
from app.security.dns_resolver import ResolvedDestination

FOLDER = Path(os.getenv("TEST_LAB_FOLDER", "/opt/tls-lab"))
BASE = "http://127.0.0.1:8080"
URL = "https://example.org"
ROUTE = "/api/tls/handshake"


class LocalTests(unittest.TestCase):
    def setUp(self):
        self.api = self.enterContext(TestClient(lab.create_app(FOLDER), base_url=BASE))
        self.dns = self.enterContext(patch.object(lab, "resolve_public_destination"))
        self.run = self.enterContext(patch.object(lab, "run_bounded_process"))

    def post(self, url=URL, mode="classical", origin=BASE):
        return self.api.post(ROUTE, json={"url": url, "mode": mode}, headers={"Origin": origin})

    def test_health(self):
        self.assertEqual(self.api.get("/healthz").json(), {"status": "ok"})
        self.assertEqual(self.api.get("/").status_code, 200)
        self.assertEqual(self.api.get("/roots.pem").status_code, 404)

    def test_preview_and_validation(self):
        response = self.post(mode="preview")
        self.assertEqual(response.json()["anchor"], "Web PKI")
        self.assertFalse(response.json()["dns_performed"])
        self.assertEqual(response.headers["cache-control"], "no-store")
        for url in ("https://localhost", "https://localhost.local", "https://169.254.169.254",
                    "https://[::1]", "https://10.1.1.1", "https://metadata.google.internal",
                    "https://user@site.org", URL + "/path", URL + "?test", URL + ":444", "http://example.org"):
            self.assertEqual(self.post(url).status_code, 422, url)
        self.dns.assert_not_called()
        self.run.assert_not_called()

    def test_cross_origin_and_unknown_host(self):
        self.assertEqual(self.post(origin="https://example.org").status_code, 403)
        self.assertEqual(self.api.post(ROUTE, json={"url":URL}).status_code, 403)
        self.assertEqual(self.api.get("/", headers={"host":"example.org"}).status_code, 403)
        self.dns.assert_not_called()

    def test_mixed_records(self):
        self.dns.return_value = ResolvedDestination("example.org",443,("1.1.1.1","127.0.0.1"))
        self.assertEqual(self.post().json()["detail"], "PUBLIC_DNS_REQUIRED")
        self.run.assert_not_called()

    def test_rejected_host_substitution(self):
        self.dns.return_value = ResolvedDestination("other.example.org",443,("1.1.1.1",))
        self.assertEqual(self.post().status_code,422)
        self.run.assert_not_called()

    def test_pinning_and_rate_limit(self):
        self.dns.return_value = ResolvedDestination("example.org",443,("1.1.1.1",))
        self.run.return_value.returncode = 2
        self.run.return_value.stderr = b"CERTIFICATE_VERIFICATION_FAILED\n"
        self.assertEqual(self.post().json()["detail"], "CERTIFICATE_VERIFICATION_FAILED")
        self.assertEqual(self.run.call_args.args[0][1:], ("1.1.1.1","example.org","X25519"))
        self.assertEqual(self.post().status_code,429)
        self.run.assert_called_once()

    def test_untrusted_anchor(self):
        data = {"certificate_evidence":{"verified_chain":[{"certificate":{"sha256_fingerprint":"0"*64}}]}}
        with self.assertRaises(ValueError):
            lab.report(data, json.loads((FOLDER / "roots.json").read_text())["roots"], "X25519")


if __name__ == "__main__":
    unittest.main()
