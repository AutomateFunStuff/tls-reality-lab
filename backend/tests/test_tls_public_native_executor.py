"""Offline and mocked execution-policy regression tests."""

import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

import app.services.tls_public_native_executor as executor
from app.security.destination_pinning import PinnedDestination
from app.services.bounded_process import (
    BoundedProcessResult, ProcessTimeoutError, ProcessOutputLimitError, ProcessExecutionError,
)
from app.services.scan_budget import ScanBudget, ScanBudgetConfig, ScanBudgetExhausted


TARGET = PinnedDestination("example.com", "93.184.216.34")
DIGEST = "a" * 64
GROUP = "X25519"


def mock_record(number):
    return {
        "certificate": {
            "version": 3, "subject": "CN=fixture", "issuer": "CN=issuer",
            "common_name": "fixture", "serial_number": str(number),
            "sha256_fingerprint": "%064X" % number,
            "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
            "public_key_algorithm": "1.2.840.10045.2.1", "public_key_bits": 256,
            "public_key_security_bits": 128, "public_key_curve": "prime256v1",
            "signature_algorithm": "1.2.840.10045.4.3.2",
            "dns_sans": ["example.com"] if number == 1 else [], "ip_sans": [],
        },
        "extensions": {
            "basic_constraints_present": True, "basic_constraints_critical": True,
            "basic_constraints_ca": number != 1, "path_length_constraint": None,
            "openssl_ca_classification": int(number != 1),
            "key_usage_present": True, "key_usage_critical": True,
            "digital_signature": number == 1, "key_cert_sign": number != 1,
            "crl_sign": number != 1, "extended_key_usage_present": False,
            "extended_key_usage_critical": None, "extended_key_usage_oids": None,
        },
    }


def fixture():
    return {
        "certificate_evidence": {
            "source": "NATIVE_X509_CHAIN_METADATA", "evidence_semantics": "CHAIN_METADATA_ONLY",
            "peer_chain_length": 2, "verified_chain_length": 3,
            "leaf_certificate": mock_record(1),
            "peer_chain": [mock_record(1), mock_record(2)],
            "verified_chain": [mock_record(1), mock_record(2), mock_record(3)],
        },
        "source": "NATIVE_PUBLIC_TLS_PROBE", "network_scope": "PUBLIC_TLS_ONLY",
        "hostname": TARGET.hostname, "ip_address": TARGET.ip_address, "port": 443,
        "requested_group": GROUP, "openssl_runtime_version": "3.6.2",
        "negotiated_protocol": "TLSv1.3", "negotiated_cipher": "TLS_AES_256_GCM_SHA384",
        "negotiated_group_id": 1034, "group_id_namespace": "OPENSSL_NID",
        "negotiated_group": GROUP, "alternative_group_name": GROUP,
        "peer_signature_scheme": "ecdsa_secp256r1_sha256",
        "handshake_completed": True, "session_reused": False,
        "certificate_verification": "VERIFIED", "hostname_verification": "VERIFIED",
        "peer_chain_length": 2, "verified_chain_length": 3,
        "ca_bundle_sha256": DIGEST, "ca_certificate_count": 150,
        "revocation_status": "NOT_ASSESSED", "client_authentication": "NOT_ASSESSED",
        "overall_pqc_readiness": "NOT_ASSESSED",
    }


def payload(**changes):
    return json.dumps({**fixture(), **changes}).encode()


def process(stdout=None, stderr=b"", returncode=0, duration=0.1):
    return BoundedProcessResult(returncode, payload() if stdout is None else stdout,
                                stderr, duration)


class PublicNativeExecutorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.binary = Path(temp.name) / "probe"
        self.binary.write_bytes(b"mock test fixture; never executed")
        self.binary.chmod(0o700)
        self.start_patch("NATIVE_BINARY", self.binary)
        self.run = self.start_patch("run_bounded_process")
        self.run.return_value = process()

    def start_patch(self, name, *args):
        patcher = patch.object(executor, name, *args)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def enable_for_mock(self):
        self.start_patch("PUBLIC_NATIVE_EXECUTION_ENABLED", True)
        self.start_patch("EXPECTED_CA_BUNDLE_SHA256", DIGEST)

    def test_default_disabled_no_process_no_budget(self):
        budget = ScanBudget()
        result = executor.execute_public_native_probe(TARGET, GROUP, budget=budget)
        self.assertEqual(result.status, executor.PublicNativeStatus.DISABLED)
        self.assertIsNone(result.evidence)
        self.assertEqual(budget.snapshot().allocated_probes, 0)
        self.run.assert_not_called()

    def test_invalid_group_before_budget(self):
        budget = ScanBudget()
        with self.assertRaises(executor.PublicNativeExecutionError):
            executor.execute_public_native_probe(TARGET, "X25519:secp256r1", budget=budget)
        self.assertEqual(budget.snapshot().allocated_probes, 0)
        self.run.assert_not_called()

    def test_invalid_destination_before_budget(self):
        target = PinnedDestination(TARGET.hostname, TARGET.ip_address)
        object.__setattr__(target, "ip_address", "127.0.0.1")
        budget = ScanBudget()
        with self.assertRaises(ValueError):
            executor.execute_public_native_probe(target, GROUP, budget=budget)
        self.assertEqual(budget.snapshot().allocated_probes, 0)
        self.run.assert_not_called()

    def test_wrong_budget_type(self):
        with self.assertRaises(executor.PublicNativeExecutionError):
            executor.execute_public_native_probe(TARGET, GROUP, budget=None)

    def test_unconfigured_ca_digest_before_budget(self):
        self.start_patch("PUBLIC_NATIVE_EXECUTION_ENABLED", True)
        budget = ScanBudget()
        with self.assertRaises(executor.PublicNativeExecutionError):
            executor.execute_public_native_probe(TARGET, GROUP, budget=budget)
        self.assertEqual(budget.snapshot().allocated_probes, 0)
        self.run.assert_not_called()

    def test_fixed_command(self):
        self.assertEqual(executor.build_public_native_probe_command(TARGET, GROUP),
                         (str(self.binary.resolve()), TARGET.ip_address, TARGET.hostname, GROUP))

    def test_symlink_executable_rejected(self):
        alias = self.binary.with_name("link")
        alias.symlink_to(self.binary)
        with patch.object(executor, "NATIVE_BINARY", alias):
            with self.assertRaises(executor.PublicNativeExecutionError):
                executor.validate_native_binary()

    def test_writable_executable_rejected(self):
        self.binary.chmod(0o722)
        with self.assertRaises(executor.PublicNativeExecutionError):
            executor.validate_native_binary()

    def test_success_consumes_shared_budget(self):
        self.enable_for_mock()
        budget = ScanBudget(ScanBudgetConfig(max_probes=1, scan_timeout=5, probe_timeout=2))
        result = executor.execute_public_native_probe(TARGET, GROUP, budget=budget)
        self.assertEqual(result.status, executor.PublicNativeStatus.COMPLETED)
        from app.services.tls_public_chains import freeze
        self.assertEqual(result.evidence, freeze(fixture()))
        self.assertEqual(budget.snapshot().allocated_probes, 1)
        self.assertFalse(budget.snapshot().active)
        self.assertLessEqual(self.run.call_args.kwargs["timeout"], 2)
        self.assertEqual(self.run.call_args.kwargs["max_output_bytes"], 262144)
        with self.assertRaises(ScanBudgetExhausted):
            executor.execute_public_native_probe(TARGET, GROUP, budget=budget)
        self.run.assert_called_once()

    def test_rate_interval_enforced(self):
        self.enable_for_mock()
        budget = ScanBudget(clock=lambda: 100.0)
        executor.execute_public_native_probe(TARGET, GROUP, budget=budget)
        with self.assertRaises(ScanBudgetExhausted):
            executor.execute_public_native_probe(TARGET, GROUP, budget=budget)
        self.run.assert_called_once()

    def test_process_errors_sanitized(self):
        self.enable_for_mock()
        for error, expected in (
            (ProcessTimeoutError("secret"), executor.PublicNativeStatus.TIMEOUT),
            (ProcessOutputLimitError("secret"), executor.PublicNativeStatus.OUTPUT_LIMIT),
            (ProcessExecutionError("secret"), executor.PublicNativeStatus.EXECUTION_FAILED),
        ):
            with self.subTest(error=type(error)):
                self.run.side_effect = error
                budget = ScanBudget()
                result = executor.execute_public_native_probe(TARGET, GROUP, budget=budget)
                self.assertEqual(result.status, expected)
                self.assertIsNone(result.evidence)
                self.assertEqual(budget.snapshot().allocated_probes, 1)
                self.assertFalse(budget.snapshot().active)

    def test_nonzero_exit_never_accepts_partial_report(self):
        self.enable_for_mock()
        for error, code, expected in (
            (b"CA_TRUST_FAILED\n", 2, executor.PublicNativeStatus.TRUST_FAILED),
            (b"CERTIFICATE_VERIFICATION_FAILED\n", 2, executor.PublicNativeStatus.VERIFICATION_FAILED),
            (b"HANDSHAKE_NOT_CONFIRMED\n", 2, executor.PublicNativeStatus.HANDSHAKE_FAILED),
            (b"", -signal.SIGALRM, executor.PublicNativeStatus.TIMEOUT),
            (b"raw peer data", 2, executor.PublicNativeStatus.EXECUTION_FAILED),
        ):
            with self.subTest(error=error):
                self.run.return_value = process(stderr=error, returncode=code)
                result = executor.execute_public_native_probe(TARGET, GROUP, budget=ScanBudget())
                self.assertEqual(result.status, expected)
                self.assertIsNone(result.evidence)

    def test_success_with_stderr_rejected(self):
        self.enable_for_mock()
        self.run.return_value = process(stderr=b"unexpected")
        result = executor.execute_public_native_probe(TARGET, GROUP, budget=ScanBudget())
        self.assertEqual(result.status, executor.PublicNativeStatus.EVIDENCE_REJECTED)

    def test_binding_mismatches_rejected(self):
        for change in (
            {"hostname": "other.com"}, {"ip_address": "8.8.8.8"}, {"port": 443.0},
            {"requested_group": "X448"}, {"ca_bundle_sha256": "b"*64},
            {"network_scope": "LOOPBACK_ONLY"}, {"source": "UNTRUSTED"},
            {"negotiated_protocol": "TLSv1.2"}, {"negotiated_group": "X448"},
            {"negotiated_cipher": "UNKNOWN"}, {"handshake_completed": 1},
            {"session_reused": True}, {"hostname_verification": "FAILED"},
            {"certificate_verification": "FAILED"}, {"peer_chain_length": 0},
            {"verified_chain_length": 11}, {"ca_certificate_count": 257},
            {"negotiated_group_id": True}, {"overall_pqc_readiness": "READY"},
            {"peer_signature_scheme": "bad\nvalue"}, {"extra": "field"},
        ):
            with self.subTest(change=change), self.assertRaises(executor.PublicNativeExecutionError):
                executor.parse_public_native_output(payload(**change), TARGET, GROUP, DIGEST)

    def test_json_rejections(self):
        for bad in (b"", b"x"*262145, b"\xff", b"{}", b"[]", b"null",
                    b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}',
                    b"[" * 3000 + b"]" * 3000):
            with self.subTest(size=len(bad)), self.assertRaises(executor.PublicNativeExecutionError):
                executor.parse_public_native_output(bad, TARGET, GROUP, DIGEST)

    def test_immutable_validated_evidence(self):
        evidence = executor.parse_public_native_output(payload(), TARGET, GROUP, DIGEST)
        with self.assertRaises(TypeError):
            evidence["port"] = 80

    def test_missing_signature_is_not_inferred(self):
        evidence = executor.parse_public_native_output(
            payload(peer_signature_scheme=None), TARGET, GROUP, DIGEST)
        self.assertIsNone(evidence["peer_signature_scheme"])

    def test_nested_chains_immutable(self):
        report = executor.parse_public_native_output(payload(), TARGET, GROUP, DIGEST)
        with self.assertRaises(TypeError):
            report["certificate_evidence"]["peer_chain"][0]["certificate"]["subject"] = "changed"

    def test_chain_mismatch_rejections(self):
        for change in ("missing", "count", "leaf", "duplicate", "conflicting", "extra"):
            with self.subTest(change=change):
                report = fixture()
                data = report["certificate_evidence"]
                if change == "missing":
                    del report["certificate_evidence"]
                elif change == "count":
                    report["peer_chain_length"] = 1
                elif change == "leaf":
                    data["leaf_certificate"] = mock_record(3)
                elif change == "duplicate":
                    data["peer_chain"][1] = mock_record(1)
                elif change == "conflicting":
                    data["verified_chain"][1]["certificate"]["subject"] = "conflict"
                else:
                    data["verified_chain"][1]["certificate"]["extra"] = "unexpected"
                with self.assertRaises(executor.PublicNativeExecutionError):
                    executor.parse_public_native_output(json.dumps(report).encode(), TARGET, GROUP, DIGEST)

    def test_invalid_duration_rejected(self):
        self.enable_for_mock()
        for duration in (float("nan"), -1, 99, True):
            with self.subTest(duration=duration):
                self.run.return_value = process(duration=duration)
                result = executor.execute_public_native_probe(TARGET, GROUP, budget=ScanBudget())
                self.assertEqual(result.status, executor.PublicNativeStatus.EVIDENCE_REJECTED)



class StrictPublicEvidenceTests(unittest.TestCase):
    def parse(self, report):
        return executor.parse_public_native_output(json.dumps(report).encode(), TARGET, GROUP, DIGEST)

    def mutate(self, section, changes, index=0):
        report = fixture()
        data = report["certificate_evidence"]
        records = [data["verified_chain"][index]]
        if index < 2:
            records.append(data["peer_chain"][index])
        if index == 0:
            records.append(data["leaf_certificate"])
        for record in records:
            record[section].update(changes)
        return report

    def reject(self, section, changes, index=0):
        with self.assertRaisesRegex(executor.PublicNativeExecutionError, "INVALID_CERTIFICATE_CHAINS"):
            self.parse(self.mutate(section, changes, index))

    def test_serial(self):
        for value in ("", "00", "-1", "0x12", "FF\n", "A"*129, True, None):
            with self.subTest(value=value):
                self.reject("certificate", {"serial_number": value})

    def test_oid_arcs(self):
        for key in ("public_key_algorithm", "signature_algorithm"):
            for value in ("3.1", "1.40", "0.99", "1.02.3", "1", "1..2", None):
                with self.subTest(key=key, value=value):
                    self.reject("certificate", {key: value})
        self.parse(self.mutate("certificate", {"signature_algorithm": "2.999.1"}))

    def test_utc_validity(self):
        for value in ("2026-02-29T00:00:00Z", "2026-01-01T25:00:00Z",
                      "2026-01-01T00:00:00+00:00", "2028-01-01T00:00:00Z", None):
            with self.subTest(value=value):
                self.reject("certificate", {"not_before": value})

    def test_key_metadata(self):
        for changes in ({"public_key_bits": True}, {"public_key_security_bits": 1025},
                        {"public_key_curve": "bad curve"}, {"version": 4},
                        {"public_key_algorithm": "1.2.840.113549.1.1.1"}):
            with self.subTest(changes=changes):
                self.reject("certificate", changes)

    def test_identity_bounds(self):
        for changes in ({"common_name": "é"*127}, {"issuer": "bad\x00name"},
                        {"subject": "\ud800"}, {"dns_sans": ["bad name"]},
                        {"ip_sans": ["fe80::1%en0"]}, {"ip_sans": ["999.0.0.1"]},
                        {"dns_sans": ["a"]*100, "ip_sans": ["::1"]}):
            with self.subTest(field=next(iter(changes))):
                self.reject("certificate", changes)
        self.parse(self.mutate("certificate", {"ip_sans": ["10.0.0.1", "::1"]}))

    def test_key_usage(self):
        for changes in ({"key_usage_present": False}, {"key_cert_sign": True},
                        {"digital_signature": False}, {"key_usage_critical": 1}):
            with self.subTest(changes=changes):
                self.reject("extensions", changes)
        self.reject("extensions", {"key_cert_sign": False}, 1)

    def test_ca_constraints(self):
        self.reject("extensions", {"path_length_constraint": 0})
        self.reject("extensions", {"openssl_ca_classification": False})
        self.reject("extensions", {"basic_constraints_present": False})
        self.reject("extensions", {"path_length_constraint": -1}, 1)
        self.parse(self.mutate("extensions", {"path_length_constraint": 0}, 1))

    def test_server_eku(self):
        oid = "1.3.6.1.5.5.7.3.1"
        values = {"extended_key_usage_present": True, "extended_key_usage_critical": False}
        for items in ([], [oid, oid], ["1.3.6.1.5.5.7.3.2"], [oid, "1.40"], [None]):
            with self.subTest(items=items):
                self.reject("extensions", {**values, "extended_key_usage_oids": items})
        self.parse(self.mutate("extensions", {**values, "extended_key_usage_oids": [oid]}))

    def test_standalone_leaf_type_confusion(self):
        for value in (1, 1.0):
            report = fixture()
            report["certificate_evidence"]["leaf_certificate"]["extensions"]["digital_signature"] = value
            with self.subTest(kind=type(value)), self.assertRaises(executor.PublicNativeExecutionError):
                self.parse(report)

    def test_nonleaf_fingerprint_format(self):
        for value in ("a"*64, "G"*64, "1"*63, None):
            with self.subTest(value=value):
                self.reject("certificate", {"sha256_fingerprint": value}, 2)


if __name__ == "__main__":
    unittest.main()
