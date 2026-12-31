"""Build or recheck a pinned, offline-only local TLS Reality Lab candidate."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

SOURCE = Path("/opt/homebrew/etc/ca-certificates/cert.pem")
HERE = Path(__file__).resolve().parent
POLICY = HERE / "candidate-v1.json"
NATIVE = HERE.parents[1] / "backend/tests/native"
ENV = dict(PATH="/usr/bin:/bin:/usr/sbin:/sbin", LC_ALL="C", OPENSSL_CONF=os.devnull)

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def select(data, expected, omit, count):
    require(sha(data) == expected, "Source changed. Repeat the anchor diagnostic.")
    pattern = rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+?)\r?\n-----END CERTIFICATE-----"
    keep, removed, end = [], [], 0
    seen = set()
    for i, match in enumerate(re.finditer(pattern, data), 1):
        require(not data[end:match.start()].strip(b" \t\r\n"), "Unexpected bundle content")
        der = base64.b64decode(b"".join(match[1].splitlines()), validate=True)
        fingerprint = sha(der)
        require(fingerprint not in seen, "Duplicate certificate")
        seen.add(fingerprint)
        if fingerprint == omit:
            removed.append(i)
        else:
            keep.append(match[0] + b"\n")
        end = match.end()
    require(not data[end:].strip(b" \t\r\n"), "Unexpected trailing content")
    require(len(removed) == 1 and len(keep) == count-1, "Unexpected certificate inventory")

    return b"".join(keep)

def run(args):
    result = subprocess.run(args, env=ENV, timeout=45, capture_output=True,
                            stdin=subprocess.DEVNULL, text=True)
    require(result.returncode == 0, result.stderr.strip()[:1600] or "Native check failed")
    return result.stdout

def verify(data, count, flags, installed=None):
    with tempfile.TemporaryDirectory(prefix="tls-lab-offline-") as temp:
        path = installed
        if path is None:
            path = Path(temp) / "candidate.pem"
            path.write_bytes(data)
            path.chmod(0o600)
        exe = Path(temp) / "check"
        sources = [NATIVE / (name + ".c") for name in (
            "tls_public_ca_store_check", "tls_public_ca_store",
            "tls_public_tls_client", "tls_public_destination_policy")]
        run(["/usr/bin/cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-pedantic", "-DTLS_LAB_ENABLE_PUBLIC_NATIVE=0",
             "-DTLS_LAB_PUBLIC_CA_BUNDLE=" + json.dumps(str(path)),
             "-DTLS_LAB_PUBLIC_CA_SHA256=" + json.dumps(sha(data)),
             *sources, *flags, "-lssl", "-lcrypto", "-o", exe])
        result = json.loads(run([exe]))
        require(result == dict(source="NATIVE_CA_STORE", network_scope="OFFLINE_ONLY",
                public_execution="DISABLED", bundle_sha256=sha(data), bundle_bytes=len(data),
                certificate_count=count, context_binding="PASSED",
                fixture_verification="NOT_ASSESSED"), "Unexpected native report")
        print("Candidate accepted:", count, "| context binding: PASSED")
        print("Candidate SHA-256:", sha(data))
        print("Offline only. Trust approval and endpoint verification not assessed.")

def unique_pairs(items):
    obj = dict(items)
    require(len(obj) == len(items), "Duplicate policy field")
    return obj


# Detect policy drift relative to this code revision. This is not trust approval.
POLICY_V1_SHA256 = "07c4722fef5464ce87a562171cebb416c7dfd7e90a1a9607bc2d30781501bc35"


def load_policy(path):
    policy = json.loads(read_file(path), object_pairs_hook=unique_pairs)
    validate_policy(policy)
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
    require(sha(canonical) == POLICY_V1_SHA256, "Policy changed. Review the v1 baseline.")
    return policy


def validate_policy(policy):
    def fields(record, names):
        require(type(record) is dict and set(record) == set(names.split()),
                "Unexpected or missing policy fields")

    fields(policy, "version scope trust_approval source candidate exclusion")
    fields(policy["source"], "path sha256 count")
    fields(policy["candidate"], "sha256 count")
    fields(policy["exclusion"], "label issuer serial_hex reason der_sha256")
    require(type(policy["version"]) is int and policy["version"] == 1 and
            policy["scope"] == "OFFLINE_CANDIDATE_ONLY" and
            policy["trust_approval"] == "NOT_ASSESSED", "Invalid policy version or scope")
    src, out, exc = policy["source"], policy["candidate"], policy["exclusion"]
    require(src["path"] == str(SOURCE), "Unexpected source path")
    require(type(src["count"]) is int and type(out["count"]) is int and
            1 <= out["count"] == src["count"] - 1 <= 255, "Invalid counts")
    for value in (src["sha256"], out["sha256"], exc["der_sha256"]):
        require(type(value) is str and re.fullmatch("[a-f0-9]{64}", value), "Invalid digest")
    require(all(type(exc[k]) is str and exc[k].strip() for k in
                ("label", "issuer", "serial_hex", "reason")), "Incomplete exclusion record")


def candidate(data, policy):
    validate_policy(policy)
    src, out = policy["source"], policy["candidate"]
    contents = select(data, src["sha256"], policy["exclusion"]["der_sha256"], src["count"])
    require(sha(contents) == out["sha256"], "Candidate digest mismatch")
    return contents


def read_file(path, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
                and not info.st_mode & 0o022 and 0 < info.st_size <= 1048576,
                "Rejected file ownership, permissions, type or size")
        if private:
            require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                    "Expected private candidate file owned by current user")
        data = stream.read(1048577)
        require(len(data) == info.st_size, "File changed while reading")
        return data


def publish(folder, data, check_only):
    if not check_only:
        folder.mkdir(mode=0o700, exist_ok=True)
    info = folder.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "Unsafe candidate directory")
    path = folder / ("candidate-v1-" + sha(data) + ".pem")
    if not check_only:
        # Link a completed file into place without replacing any existing entry.
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            staged = Path(tmp) / "bundle"
            staged.write_bytes(data)
            staged.chmod(0o600)
            try:
                os.link(staged, path)
            except FileExistsError:
                pass
    require(read_file(path, private=True) == data, "Stored candidate mismatch")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify existing output without installing")
    args = parser.parse_args()
    require(sys.platform == "darwin", "This policy is for Apple Silicon Homebrew")
    policy = load_policy(POLICY)
    data = candidate(read_file(SOURCE), policy)
    root = Path("/opt/homebrew/opt/openssl@3")
    flags = ["-I", root/"include", "-L", root/"lib", "-Wl,-rpath," + str(root/"lib")]
    count = policy["candidate"]["count"]
    if not args.check:
        verify(data, count, flags)
    path = publish(Path.home() / ".tls-reality-lab", data, args.check)
    verify(data, count, flags, installed=path)
    print("Verified local candidate:", path.name)
    print("Policy v1 | public execution DISABLED | trust approval NOT ASSESSED")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        sys.exit("Stopped: " + str(exc))
