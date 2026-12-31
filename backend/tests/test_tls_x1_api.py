"""No public traffic. Exercise the ASGI boundary with an isolated CLI double."""
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.api import x1_local as api
from app.security.tls_origin_policy import X1_ORIGIN

PATH = "/api/tls/handshake"
BASE = "http://127.0.0.1:8011"


def fixture(group="X25519", **overrides):
    record = dict(hostname=api.X1_HOST, port=443, negotiated_protocol="TLSv1.3",
                  negotiated_group=group.lower(), requested_group=group,
                  negotiated_cipher="TLS_AES_128_GCM_SHA256", peer_signature_scheme="rsa_pss_rsae_sha256",
                  verified_chain_length=4, certificate_verification="VERIFIED",
                  hostname_verification="VERIFIED", revocation_status="NOT_ASSESSED",
                  anchor=api.X1_ANCHOR, hybrid_key_exchange=group == "X25519MLKEM768",
                  overall_pqc_readiness="NOT_ASSESSED")
    chain = [dict(version=3, subject=f"CN=Test {i}", issuer="CN=Test CA",
                  common_name=f"Test {i}", serial_number=str(i + 1),
                  sha256_fingerprint=api.X1_DER if i == 3 else f"{i + 1:064X}",
                  not_before="2026-01-01T00:00:00Z", not_after="2027-01-01T00:00:00Z",
                  public_key_algorithm="1.2.840.10045.2.1", public_key_bits=256,
                  public_key_security_bits=128, public_key_curve="prime256v1",
                  signature_algorithm="1.2.840.10045.4.3.2", dns_sans=[], ip_sans=[])
             for i in range(4)]
    for i, cert in enumerate(chain):
        cert["extensions"] = dict(
            basic_constraints_present=True, basic_constraints_critical=True,
            basic_constraints_ca=i > 0, path_length_constraint=None,
            openssl_ca_classification=int(i > 0), key_usage_present=True,
            key_usage_critical=True, digital_signature=i == 0, key_cert_sign=i > 0,
            crl_sign=i > 0, extended_key_usage_present=i == 0,
            extended_key_usage_critical=False if not i else None,
            extended_key_usage_oids=["1.3.6.1.5.5.7.3.1"] if not i else None)
    record.update(peer_chain=chain[:3], verified_chain=chain)
    record.update(overrides)
    return SimpleNamespace(returncode=0, stderr=b"", stdout=json.dumps(record).encode())


class LocalApiTests(unittest.TestCase):
    def setUp(self):
        process = patch.object(api, "run_bounded_process", return_value=fixture())
        self.run = process.start()
        self.addCleanup(process.stop)
        self.client = self.make_client("1")

    def make_client(self, live, peer="127.0.0.1"):
        with patch.dict(os.environ, TLS_LAB_X1_LIVE=live):
            client = TestClient(api.create_app(), base_url=BASE, client=(peer, 12345))
        self.addCleanup(client.close)
        return client

    def send(self, mode="classical", url=X1_ORIGIN, **options):
        return self.client.post(PATH, json={"url": url, "mode": mode}, **options)

    def test_default_is_preview(self):
        r = self.client.post(PATH, json={"url": X1_ORIGIN + ":443/"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["origin"], X1_ORIGIN)
        self.assertFalse(r.json()["handshake_performed"])
        self.assertEqual(r.headers["cache-control"], "no-store")
        self.run.assert_not_called()

    def test_live_disabled(self):
        r = self.make_client("").post(PATH, json={"url": X1_ORIGIN, "mode": "hybrid"})
        self.assertEqual(r.json()["detail"], "LIVE_DISABLED")
        self.run.assert_not_called()

    def test_unauthorized(self):
        self.assertEqual(self.send(url="https://example.com").status_code, 403)
        self.run.assert_not_called()

    def test_bad_input_redacted(self):
        for payload in ({"url": "https://user:secret@example.com"}, {"url": X1_ORIGIN, "token": "secret"},
                        {"url": X1_ORIGIN, "mode": "secret"}):
            r = self.client.post(PATH, json=payload)
            self.assertEqual(r.status_code, 422)
            self.assertNotIn("secret", r.text)
        self.run.assert_not_called()

    def test_remote_client(self):
        r = self.make_client("1", "192.0.2.1").post(PATH, json={"url": X1_ORIGIN, "mode": "hybrid"})
        self.assertEqual(r.status_code, 403)
        self.run.assert_not_called()

    def test_browser_and_host_limits(self):
        for headers in ({"origin": "https://example.com"}, {"host": "example.com:8011"}):
            self.assertEqual(self.send(headers=headers).status_code, 403)
        self.run.assert_not_called()

    def test_body_limits(self):
        self.assertEqual(self.client.post(PATH, content="abc").status_code, 415)
        self.assertEqual(self.send(url="x" * 5000).status_code, 413)
        self.run.assert_not_called()

    def test_classical(self):
        r = self.send(url=X1_ORIGIN + "/")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["hybrid_key_exchange"])
        self.assertEqual(self.run.call_args.args[0][-2:], (X1_ORIGIN, "--connect-x1-once"))
        self.assertEqual(r.headers["cache-control"], "no-store")

    def test_hybrid(self):
        self.run.return_value = fixture("X25519MLKEM768")
        r = self.send("hybrid")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["hybrid_key_exchange"])
        self.assertEqual(self.run.call_args.args[0][-1], "--connect-x1-hybrid-once")

    def test_no_fallback(self):
        self.assertEqual(self.send("hybrid").status_code, 502)
        self.run.assert_called_once()

    def test_wrong_anchor_and_extra_output(self):
        for bad in (fixture(anchor="unknown"), fixture(raw="secret"), fixture(hostname="example.com")):
            self.run.return_value = bad
            r = self.send()
            self.assertEqual(r.status_code, 502)
            self.assertNotIn("secret", r.text)

    def test_timeout_releases_slot(self):
        self.run.side_effect = [api.ProcessTimeoutError("secret"), fixture()]
        r = self.send()
        self.assertEqual(r.status_code, 504)
        self.assertNotIn("secret", r.text)
        self.assertEqual(self.send().status_code, 200)

    def test_busy(self):
        def nested(*args, **kwargs):
            self.assertEqual(self.send().status_code, 429)
            return fixture()
        self.run.side_effect = nested
        self.assertEqual(self.send().status_code, 200)
        self.run.assert_called_once()

    def test_two_paths_one_process(self):
        r = self.send()
        self.assertEqual(len(r.json()["peer_chain"]), 3)
        self.assertEqual(len(r.json()["verified_chain"]), 4)
        self.run.assert_called_once()

    def reject_path(self, edit):
        data = json.loads(fixture().stdout)
        edit(data)
        self.run.return_value = fixture(**{k: data[k] for k in ("verified_chain", "peer_chain")})
        self.assertEqual(self.send().status_code, 502)

    def test_different_leaf(self):
        self.reject_path(lambda r: r["peer_chain"][0].update(common_name="different"))

    def test_conflicting_intermediate(self):
        self.reject_path(lambda r: r["peer_chain"][1].update(serial_number="ABC"))

    def test_wrong_root_digest(self):
        self.reject_path(lambda r: r["verified_chain"][-1].update(sha256_fingerprint="F" * 64))

    def test_chain_count_mismatch(self):
        self.reject_path(lambda r: r["verified_chain"].pop(1))

    def test_duplicated_peer(self):
        self.reject_path(lambda r: r["peer_chain"].append(r["peer_chain"][0]))

    def test_malformed_metadata(self):
        self.reject_path(lambda r: r["verified_chain"][2].update(not_after="invalid"))

    def test_usage_metadata_same_handshake(self):
        data = self.send().json()
        self.assertTrue(data["peer_chain"][0]["extensions"]["digital_signature"])
        self.assertTrue(data["verified_chain"][-1]["extensions"]["basic_constraints_ca"])
        self.run.assert_called_once()

    def test_missing_extension_record(self):
        self.reject_path(lambda r: r["peer_chain"][0].pop("extensions"))

    def test_invalid_ca_usage(self):
        self.reject_path(lambda r: r["verified_chain"][-1]["extensions"].update(key_cert_sign=False))

    def test_inconsistent_absent_extension(self):
        self.reject_path(lambda r: r["verified_chain"][-1]["extensions"].update(key_usage_present=False))

    def test_conflicting_usage_across_paths(self):
        self.reject_path(lambda r: r["peer_chain"][1]["extensions"].update(crl_sign=False))

class AuthorizedOriginTests(unittest.TestCase):
    def setUp(self):
        from pathlib import Path
        import tempfile
        from app.security import tls_origin_policy as policy
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "authorized-origin.txt"
        active = patch.object(policy, "ORIGIN_FILE", self.path)
        active.start()
        self.addCleanup(active.stop)
        self.url = "https://lab.example.org"
        self.path.write_text(self.url + "\n")
        self.path.chmod(0o600)

    def test_exact_site_only(self):
        self.assertEqual(api.authorize_origin(self.url + ":443/").origin, self.url)
        for value in (self.url + ".example.org", self.url + "/admin", self.url + ":8443"):
            with self.assertRaises(ValueError):
                api.authorize_origin(value)

    def test_strict_file(self):
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            api.authorize_origin(self.url)
        self.path.chmod(0o600)
        self.path.write_text(self.url + "\nhttps://example.org")
        with self.assertRaises(ValueError):
            api.authorize_origin(self.url)

    def test_unexpected_host_fails(self):
        with patch.object(api, "run_bounded_process", return_value=fixture()):
            with self.assertRaisesRegex(ValueError, "Unbound"):
                api.execute(self.url, "classical")

    def test_bound_response(self):
        with patch.object(api, "run_bounded_process", return_value=fixture(hostname="lab.example.org")):
            self.assertEqual(api.execute(self.url, "classical").hostname, "lab.example.org")
