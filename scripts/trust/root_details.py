"""Read-only metadata for differences already identified by compare_roots."""
import base64
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

USAGES = ("digitalSignature", "contentCommitment", "keyEncipherment", "dataEncipherment",
          "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly")


def build(exe, env):
    flags = []
    if sys.platform == "darwin":
        root = "/opt/homebrew/opt/openssl@3"
        flags = ["-I" + root + "/include", "-L" + root + "/lib", "-Wl,-rpath," + root + "/lib"]
    subprocess.run(["/usr/bin/cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                    str(Path(__file__).with_suffix(".c")), *flags, "-lcrypto", "-o", exe],
                   stdin=subprocess.DEVNULL, check=True, timeout=30, env=env)


def inspect(exe, der, fingerprint, now, env):
    if hashlib.sha256(der).hexdigest() != fingerprint:
        raise ValueError("Inventory fingerprint mismatch")
    output = subprocess.run([exe], input=der, capture_output=True, check=True,
                            timeout=5, env=env).stdout.decode("ascii")
    (subject, issuer, serial, start, end, key, bits, sig, ca, limit,
     usage, issued, signature) = output.splitlines()
    mask = (128, 64, 32, 16, 8, 4, 2, 1, 32768)
    usages = None if usage == "ABSENT" else [
        name for name, bit in zip(USAGES, mask) if int(usage) & bit]
    validity = "NOT_YET_VALID" if now < start else "EXPIRED" if now > end else "IN_RANGE"
    return dict(subject=subject, issuer=issuer, serial_hex=serial, not_before=start,
                not_after=end, validity=validity, public_key=key, bits=int(bits),
                signature_algorithm=sig, basic_constraints=ca,
                path_length=None if limit == "NONE" else int(limit), key_usage=usages,
                self_issued=issued == "YES", self_signature=signature)


def enrich(report, candidate, reference, builder, pattern):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    policy = builder["load_policy"](builder["POLICY"])
    excluded = policy["exclusion"]["der_sha256"]
    env = builder["ENV"]
    with tempfile.TemporaryDirectory() as folder:
        exe = Path(folder) / "details"
        build(exe, env)
        for side, data in (("candidate_only", candidate), ("reference_only", reference)):
            blocks = list(pattern.finditer(data))
            for record in report[side]:
                match = blocks[record["position"] - 1]
                der = base64.b64decode(b"".join(match[1].splitlines()), validate=True)
                fp = record["der_sha256"]
                record.update(inspect(exe, der, fp, now, env))
                record["review"] = ("POLICY_EXCLUSION" if fp == excluded else
                                    "REVIEW_PROVENANCE" if side == "candidate_only" else
                                    "REVIEW_SCOPE")
    report["evaluated_utc"] = now
