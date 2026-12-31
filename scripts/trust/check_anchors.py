"""Offline inventory of selectable anchors. Does not grant trust or contact sites."""
from pathlib import Path
import runpy
import subprocess
import sys


def main():
    client = runpy.run_path(str(Path(__file__).with_name("x1_handshake.py")))
    root = Path("/opt/homebrew/opt/openssl@3")
    flags = ["-I", root / "include", "-L", root / "lib", "-Wl,-rpath," + str(root / "lib")]
    data = client["x1"]["roots"]["installed"]()
    print("Local candidate verified. No DNS or endpoint requests.")
    failed = False
    for name, (fingerprint, _) in client["PINS"].items():
        print(name, fingerprint, flush=True)
        try:
            client["preflight"](data, flags, name)
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            print("  UNAVAILABLE:", str(exc)[:200])
            failed = True
        else:
            print("  PASSED")
    return int(failed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit("Managed candidate unavailable: " + str(exc)[:200])
