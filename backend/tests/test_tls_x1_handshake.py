"""Offline tests only. No executable launch, DNS requests or sockets."""
import contextlib
import io
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from app.security.dns_resolver import ResolvedDestination

tool = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/trust/x1_handshake.py"))
env = tool["main"].__globals__
host = tool["HOST"]


class X1HandshakeTests(unittest.TestCase):
    def test_offline_default(self):
        with patch.dict(env, destination=Mock()), contextlib.redirect_stdout(io.StringIO()):
            tool["main"]([])
            env["destination"].assert_not_called()

    def test_no_target_or_abbreviation(self):
        for args in (["--connect"], ["--connect-x1-once", "example.com"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                tool["main"](args)

    def test_fixed_hostname(self):
        answer = ResolvedDestination(host, 443, ("93.184.216.34",))
        resolver = Mock(return_value=answer)
        with patch.dict(env, resolve_public_destination=resolver):
            self.assertEqual(tool["destination"]().hostname, host)
        resolver.assert_called_once_with("https://valid.x1.test-certs.letsencrypt.org")

    def test_mixed_dns_or_wrong_host(self):
        for name, ips in ((host, ("93.184.216.34", "127.0.0.1")), ("example.com", ("93.184.216.34",))):
            with self.assertRaises(ValueError):
                answer = ResolvedDestination(name, 443, ips)
                with patch.dict(env, resolve_public_destination=Mock(return_value=answer)):
                    tool["destination"]()

    def test_no_retry_on_failure(self):
        failure = SimpleNamespace(returncode=2, stderr=b"DNS_ERROR", stdout=b"partial")
        with patch.object(tool["native"], "run_bounded_process", return_value=failure) as run:
            with self.assertRaises(ValueError):
                tool["once"](Path("/unused"), None)
            run.assert_called_once()

    def test_wrong_anchor_or_count(self):
        for count, fp in ((1, "0" * 64), (2, tool["x1"]["DER_SHA256"])):
            chain = [{"certificate": {"sha256_fingerprint": fp}}]
            with self.assertRaisesRegex(ValueError, "pinned X1"):
                tool["summary"]({"ca_certificate_count": count,
                                 "certificate_evidence": {"verified_chain": chain}})

    def test_modes_are_exclusive(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            tool["main"](["--connect-x1-once", "--connect-x1-hybrid-once"])

    def test_hybrid_has_no_target_argument(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            tool["main"](["--connect-x1-hybrid-once", "example.com"])

    def test_fixed_modes_reach_build_and_parser(self):
        for flag, group in (("--connect-x1-once", "X25519"),
                            ("--connect-x1-hybrid-once", "X25519MLKEM768")):
            with self.subTest(group=group), contextlib.redirect_stdout(io.StringIO()), \
                    patch.dict(env, sys=SimpleNamespace(platform="darwin"), destination=Mock(),
                               build=Mock(), once=Mock(return_value={}),
                               x1={"roots": {"installed": Mock()}, "check": Mock(),
                                   "select_x1": Mock()}):
                tool["main"]([flag])
                for name in ("build", "once"):
                    env[name].assert_called_once()
                    self.assertEqual(env[name].call_args.args[-1], group)

    def test_unapproved_group_never_launched(self):
        with patch.object(tool["native"], "run_bounded_process") as run:
            with self.assertRaisesRegex(ValueError, "Unexpected X1 group"):
                tool["once"](Path("/unused"), None, "X25519MLKEM768:X25519")
            run.assert_not_called()

    def test_hybrid_failure_never_retries(self):
        failure = SimpleNamespace(returncode=2, stderr=b"HANDSHAKE_NOT_CONFIRMED\n")
        with patch.object(tool["native"], "run_bounded_process", return_value=failure) as run:
            with self.assertRaisesRegex(ValueError, "HANDSHAKE_FAILED"):
                tool["once"](Path("/unused"), None, tool["HYBRID"])
            run.assert_called_once()

    def test_classical_result_cannot_count_as_hybrid(self):
        result = SimpleNamespace(returncode=0, stderr=b"", stdout=b"fixture")
        with patch.object(tool["native"], "run_bounded_process", return_value=result), \
             patch.object(tool["native"], "parse_public_native_output",
                          return_value={"negotiated_group": "x25519"}) as parse:
            with self.assertRaisesRegex(ValueError, "group mismatch"):
                tool["once"](Path("/unused"), None, tool["HYBRID"])
            parse.assert_called_once_with(b"fixture", None, "X25519MLKEM768", tool["x1"]["PEM_SHA256"])

    def test_hybrid_success_limits_claim(self):
        result = SimpleNamespace(returncode=0, stderr=b"", stdout=b"fixture")
        with patch.object(tool["native"], "run_bounded_process", return_value=result), \
             patch.object(tool["native"], "parse_public_native_output",
                          return_value={"negotiated_group": "x25519mlkem768"}), \
             patch.dict(env, summary=Mock(return_value={})):
            report = tool["once"](Path("/unused"), None, tool["HYBRID"])
            self.assertTrue(report["hybrid_key_exchange"])
            self.assertEqual(report["overall_pqc_readiness"], "NOT_ASSESSED")
