"""URL authorization tests with no real DNS, native build or connection."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch

from app.security.tls_origin_policy import authorize_origin

URL = "https://valid.x1.test-certs.letsencrypt.org"
client = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/trust/x1_handshake.py"))
env = client["main"].__globals__


class OriginPolicyTests(unittest.TestCase):
    def test_canonical_origin(self):
        for raw in (URL, URL + "/", URL.upper(), URL + ":443", URL + ":443/"):
            target = authorize_origin(raw)
            self.assertEqual((target.origin, target.port, target.anchor), (URL, 443, "ISRG Root X1"))

    def test_unlisted_hosts(self):
        for raw in ("https://example.com", URL + ".example.com",
                    URL.replace("valid.", "a.valid."), URL.replace("valid.", "expired.")):
            with self.assertRaisesRegex(ValueError, "ORIGIN_NOT_AUTHORIZED"):
                authorize_origin(raw)

    def test_invalid_origin_forms(self):
        for raw in (None, "", URL + ".", URL + ":444", URL + ":0443", URL + "/path",
                    URL + "?foo", URL + "#x", URL + "%2f", URL + "\\", URL + "\n",
                    "https://127.0.0.1", "https://[::1]", URL.replace("https:", "http:")):
            with self.assertRaises(ValueError):
                authorize_origin(raw)

    def test_no_credentials_in_errors(self):
        with self.assertRaises(ValueError) as caught:
            authorize_origin(URL.replace("https://", "https://user:secret@"))
        self.assertEqual(str(caught.exception), "INVALID_HTTPS_ORIGIN")

    def test_preview_never_resolves(self):
        out = io.StringIO()
        with patch.dict(env, resolve_public_destination=Mock(), x1={}, once=Mock()), \
                contextlib.redirect_stdout(out):
            client["main"](["--url", URL + ":443/"])
            env["resolve_public_destination"].assert_not_called()
            env["once"].assert_not_called()
        report = json.loads(out.getvalue())
        self.assertEqual(report["origin"], URL)
        self.assertEqual(report["mode"], "OFFLINE")
        self.assertFalse(report["handshake_performed"])

    def test_reject_before_preflight_for_both_modes(self):
        for flag in ("--connect-x1-once", "--connect-x1-hybrid-once"):
            with patch.dict(env, destination=Mock(), x1={}, once=Mock()):
                with self.assertRaisesRegex(ValueError, "ORIGIN_NOT_AUTHORIZED"):
                    client["main"]([flag, "--url", "https://example.com"])
                env["destination"].assert_not_called()
                env["once"].assert_not_called()

    def test_duplicate_url_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            client["main"](["--url", URL, "--url", URL])

    def test_direct_destination_rechecks_policy(self):
        with patch.dict(env, resolve_public_destination=Mock()):
            with self.assertRaisesRegex(ValueError, "ORIGIN_NOT_AUTHORIZED"):
                client["destination"]("https://example.com")
            env["resolve_public_destination"].assert_not_called()
