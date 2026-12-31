"""Check a staged local release in a temporary installation. No merge or tag."""
import http.client
import json
import os
from pathlib import Path
import platform
import runpy
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
DEMO = "https://valid.x1.test-certs.letsencrypt.org"
X2 = "https://valid.x2.test-certs.letsencrypt.org"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def snapshot(dest):
    tree = git("write-tree")
    # Export just the index. Exclude untracked files, existing virtualenvs and caches.
    subprocess.run(["git", "checkout-index", "--all", "--prefix=" + str(dest) + "/"],
                   cwd=ROOT, check=True)
    require(git("write-tree") == tree, "Index changed during export")
    return tree


def probe(site, mode, expected, anchor=None, browser_origin="http://127.0.0.1:5173"):
    connection = http.client.HTTPConnection("127.0.0.1", 5173, timeout=5)
    try:
        connection.request("POST", "/api/tls/handshake", json.dumps(dict(url=site, mode=mode)),
                           {"Content-Type": "application/json", "Origin": browser_origin})
        response = connection.getresponse()
        require(response.getheader("Cache-Control") == "no-store", "Cache protection missing")
        body = json.loads(response.read(4096))
        if anchor is not None:
            require(response.status == 200 and body.get("origin") == site and
                    body.get("authorization") == "ALLOWED" and body.get("mode") == "preview" and
                    body.get("dns_performed") is False and body.get("handshake_performed") is False
                    and body.get("anchor") == anchor, "Unexpected preview result")
        else:
            require(response.status == 403 and body == {"detail": expected},
                    f"Expected {expected}, got HTTP {response.status}")
    finally:
        connection.close()


def smoke(repo, home, env):
    lab = runpy.run_path(str(repo / "scripts/lab.py"))
    for port in (8011, 5173):
        lab["check_port"](port)
    proc = subprocess.Popen([sys.executable, "scripts/lab.py"], cwd=repo, env=env)
    try:
        deadline = time.monotonic() + 35
        while True:
            require(proc.poll() is None, "Launcher exited before smoke test")
            if lab["ready"](8011) and lab["ready"](5173):
                break
            require(time.monotonic() < deadline, "Preview startup timed out")
            time.sleep(.3)
        probe(DEMO, "preview", None, "ISRG Root X1")
        probe(X2, "preview", "ORIGIN_NOT_AUTHORIZED")
        probe(DEMO, "preview", "LOCAL_ONLY", browser_origin="https://invalid.example")
        rules = home / ".tls-reality-lab/authorized-origin.txt"
        with rules.open("x", encoding="ascii") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(X2 + " ISRG Root X2\n")
        probe(X2, "preview", None, "ISRG Root X2")
        rules.unlink()
        probe(X2, "preview", "ORIGIN_NOT_AUTHORIZED")
        require(proc.poll() is None, "Launcher exited unexpectedly")
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=22)
    require(proc.returncode == 0, "Launcher shutdown failed")
    for port in (8011, 5173):
        lab["check_port"](port)
    print("PASS · preview, origin restrictions, temporary X2 policy and shutdown", flush=True)


def main():
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "Use the Apple Silicon Mac for the local release check")
    require(Path(git("rev-parse", "--show-toplevel")).resolve() == ROOT, "Unexpected project root")
    require(not git("diff", "--name-only"), "Stage intended edits before running this check")
    require(not git("ls-files", "--others", "--exclude-standard"), "Review untracked files first")
    subprocess.run(["git", "diff", "--cached", "--check"], cwd=ROOT, check=True)
    lab = runpy.run_path(str(ROOT / "scripts/lab.py"))
    for port in (8011, 5173):
        lab["check_port"](port)
    with tempfile.TemporaryDirectory(prefix="tls-release-") as tmp:
        repo, home = Path(tmp) / "repo", Path(tmp) / "home"
        repo.mkdir()
        home.mkdir(mode=0o700)
        tree = snapshot(repo)
        print("Checking staged tree", tree, flush=True)
        require((repo / "README.md").read_text().startswith("# TLS Reality Lab"),
                "Install the release README before checking")
        env = dict(os.environ, TLS_LAB_X1_LIVE="0", PYTHONNOUSERSITE="1")
        for key in ("VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME", "NODE_PATH", "PYTEST_ADDOPTS"):
            env.pop(key, None)

        def run(*args, cwd=repo):
            print("+", *args, flush=True)
            subprocess.run(args, cwd=cwd, env=env, check=True, timeout=600)

        run("npm", "ci", "--no-fund", "--no-audit")
        run(sys.executable, "-m", "venv", "backend/.venv")
        python = repo / "backend/.venv/bin/python"
        run(python, "-m", "pip", "install", "-r", "requirements-dev.txt", cwd=repo / "backend")
        run(python, "-m", "pip", "check")
        env["HOME"] = str(home)
        run("npm", "test")
        run("npm", "run", "lint")
        run("npm", "run", "build")
        run(python, "scripts/trust/build_candidate.py")
        run(python, "scripts/trust/check_anchors.py")
        run(python, "scripts/build_test_helpers.py")
        run(python, "-m", "pytest", "-q", cwd=repo / "backend")
        smoke(repo, home, env)
        require(git("write-tree") == tree, "Staged content changed during validation")
    print("RELEASE CHECK PASSED · staged tree", tree)
    print("No Git commit, branch change, tag or publication performed.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit("RELEASE CHECK STOPPED · " + str(exc))
