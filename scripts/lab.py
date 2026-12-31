"""Run the two loopback services together on macOS. No elevated privileges."""
import argparse
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
DEMO = "https://valid.x1.test-certs.letsencrypt.org"


def check_port(port):
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((HOST, port))
            sock.listen()
        except OSError as exc:
            raise RuntimeError(
                f"Cannot use {HOST}:{port} ({exc}). Check the listener with "
                f"lsof -nP -iTCP:{port} -sTCP:LISTEN. "
                "Stop your old lab in its terminal with Ctrl+C and retry."
            ) from exc


def ready(port):
    # Exercise Vite and FastAPI together. Preview never resolves the demo host.
    conn = http.client.HTTPConnection(HOST, port, timeout=1)
    try:
        conn.request("POST", "/api/tls/handshake",
                     json.dumps({"url": DEMO, "mode": "preview"}),
                     {"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"})
        res = conn.getresponse()
        return res.status == 200 and json.loads(res.read(4096)) == {
            "mode": "preview", "origin": DEMO, "anchor": "ISRG Root X1",
            "authorization": "ALLOWED", "dns_performed": False, "handshake_performed": False,
        }
    except (OSError, http.client.HTTPException, ValueError):
        return False
    finally:
        conn.close()


def stop(children):
    for child in reversed(children):
        if child.poll() is None:
            child.terminate()
    for child in children:
        try:
            child.wait(timeout=6)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Enable authorized handshakes on request")
    args = parser.parse_args()
    children = []
    stopping = False

    def request_stop(*_):
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, request_stop)
    try:
        for port in (8011, 5173):
            check_port(port)
        python = ROOT / "backend/.venv/bin/python"
        vite = ROOT / "node_modules/.bin/vite"
        if not os.access(python, os.X_OK):
            raise RuntimeError("Missing backend/.venv/bin/python. Set up the backend environment first.")
        if not os.access(vite, os.X_OK) or not shutil.which("node"):
            raise RuntimeError("Install Node and run npm ci in the project root first.")
        env = dict(os.environ, TLS_LAB_X1_LIVE="1" if args.live else "0")
        children.append(subprocess.Popen(
            [python, "-m", "uvicorn", "app.api.x1_local:app", "--host", HOST,
             "--port", "8011", "--no-proxy-headers", "--no-access-log"],
            cwd=ROOT / "backend", env=env, start_new_session=True))
        children.append(subprocess.Popen(
            [vite, "--host", HOST, "--port", "5173", "--strictPort"],
            cwd=ROOT, start_new_session=True, stdin=subprocess.DEVNULL))
        deadline = time.monotonic() + 25
        started = False
        while not stopping:
            for name, child in zip(("API", "Vite"), children):
                if child.poll() is not None:
                    raise RuntimeError(f"{name} exited with code {child.returncode}. See output above.")
            if not started:
                if ready(8011) and ready(5173):
                    started = True
                    mode = "Live enabled" if args.live else "Preview only"
                    print(f"Lab ready · {mode} · http://127.0.0.1:5173/ · Ctrl+C stops both", flush=True)
                elif time.monotonic() >= deadline:
                    raise RuntimeError("Local preview failed to respond correctly within 25 seconds.")
            time.sleep(0.3)
        return 0
    except (OSError, RuntimeError) as exc:
        print(f"Lab startup or runtime error: {exc}", file=sys.stderr)
        return 1
    finally:
        stop(children)


if __name__ == "__main__":
    sys.exit(main())
