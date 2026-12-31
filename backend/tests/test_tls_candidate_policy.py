"""No network or installed Homebrew bundle required."""
import base64
import json
from pathlib import Path
import runpy
import tempfile
import unittest

tool = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/trust/build_candidate.py"))
sha = tool["sha"]


def block(data):
    return b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(data) + b"\n-----END CERTIFICATE-----\n"


class CandidatePolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads(tool["POLICY"].read_text())
        tool["validate_policy"](self.policy)
        self.out = block(b"one") + block(b"three")
        self.source = block(b"one") + block(b"two") + block(b"three")
        self.policy["source"].update(count=3, sha256=sha(self.source))
        self.policy["candidate"].update(count=2, sha256=sha(self.out))
        self.policy["exclusion"]["der_sha256"] = sha(b"two")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "trust"

    def test_exact_der_exclusion(self):
        self.assertEqual(tool["candidate"](self.source, self.policy), self.out)

    def test_changed_source(self):
        with self.assertRaises(ValueError):
            tool["candidate"](self.source + b"\n", self.policy)

    def test_wrong_output_digest(self):
        self.policy["candidate"]["sha256"] = "a"*64
        with self.assertRaises(ValueError):
            tool["candidate"](self.source, self.policy)

    def test_missing_exclusion(self):
        self.policy["exclusion"]["der_sha256"] = "b"*64
        with self.assertRaises(ValueError):
            tool["candidate"](self.source, self.policy)

    def test_duplicate_certificate(self):
        data = block(b"one") * 2 + block(b"two")
        with self.assertRaises(ValueError):
            tool["select"](data, sha(data), sha(b"two"), 3)

    def test_policy_scope(self):
        self.policy["trust_approval"] = "APPROVED"
        with self.assertRaises(ValueError):
            tool["candidate"](self.source, self.policy)

    def test_idempotent_private_install(self):
        path = tool["publish"](self.folder, self.out, False)
        inode = path.stat().st_ino
        for check in (True, False):
            self.assertEqual(path, tool["publish"](self.folder, self.out, check))
            self.assertEqual(path.stat().st_ino, inode)

    def test_tampering_never_overwritten(self):
        path = tool["publish"](self.folder, self.out, False)
        path.write_bytes(b"altered")
        with self.assertRaises(ValueError):
            tool["publish"](self.folder, self.out, False)
        self.assertEqual(path.read_bytes(), b"altered")

    def test_symlink_directory(self):
        self.folder.symlink_to(self.folder.parent, target_is_directory=True)
        with self.assertRaises(ValueError):
            tool["publish"](self.folder, self.out, False)

    def test_check_only_does_not_create(self):
        with self.assertRaises(FileNotFoundError):
            tool["publish"](self.folder, self.out, True)
        self.assertFalse(self.folder.exists())

    def test_repository_policy_baseline(self):
        policy = tool["load_policy"](tool["POLICY"])
        self.assertEqual(policy["candidate"]["count"], 178)
        self.assertEqual(policy["trust_approval"], "NOT_ASSESSED")

    def test_policy_formatting_is_immaterial(self):
        policy = json.loads(tool["POLICY"].read_bytes())
        path = self.folder.parent / "policy.json"
        path.write_text(json.dumps(policy, sort_keys=True))
        path.chmod(0o600)
        self.assertEqual(tool["load_policy"](path), policy)

    def test_unreviewed_policy_change(self):
        path = self.folder.parent / "policy.json"
        for section, field, value in (
            ("source", "sha256", "1" * 64),
            ("candidate", "sha256", "2" * 64),
            ("exclusion", "der_sha256", "3" * 64),
            ("exclusion", "issuer", "Different issuer"),
            ("exclusion", "serial_hex", "01"),
        ):
            with self.subTest(section=section, field=field):
                policy = json.loads(tool["POLICY"].read_bytes())
                policy[section][field] = value
                path.write_text(json.dumps(policy))
                path.chmod(0o600)
                with self.assertRaisesRegex(ValueError, "Policy changed"):
                    tool["load_policy"](path)

    def test_unknown_policy_fields(self):
        for section in (None, "source", "candidate", "exclusion"):
            with self.subTest(section=section):
                policy = json.loads(tool["POLICY"].read_bytes())
                record = policy if section is None else policy[section]
                record["approved"] = True
                with self.assertRaisesRegex(ValueError, "policy fields"):
                    tool["validate_policy"](policy)

    def test_nested_duplicate_policy_fields(self):
        path = self.folder.parent / "policy.json"
        path.write_text('{"candidate":{"count":178,"count":178}}')
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "Duplicate policy field"):
            tool["load_policy"](path)

    def test_policy_symlink_rejected(self):
        path = self.folder.parent / "policy.json"
        path.symlink_to(tool["POLICY"])
        with self.assertRaises(OSError):
            tool["load_policy"](path)

    def test_candidate_is_not_runtime_trust(self):
        from app.services import tls_public_native_executor as executor

        self.assertIs(executor.PUBLIC_NATIVE_EXECUTION_ENABLED, False)
        self.assertIsNone(executor.EXPECTED_CA_BUNDLE_SHA256)
