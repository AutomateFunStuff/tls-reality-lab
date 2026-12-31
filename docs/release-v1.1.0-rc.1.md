# TLS Reality Lab v1.1.0-rc.1

This release candidate packages the dashboard, FastAPI service, public CA bundle and OpenSSL client together for Linux AMD64 and ARM64. Run the following command, then open [Live TLS](http://127.0.0.1:8080/).

```sh
docker run --rm --init --read-only --cap-drop=ALL --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m --pids-limit 96 --memory 512m -p 127.0.0.1:8080:8080 ghcr.io/automatefunstuff/tls-reality-lab:v1.1.0-rc.1
```

Press Ctrl+C to stop. Use only on a trusted machine with the loopback binding shown above.

## What changed since v1.0.0

- Check a public HTTPS hostname on port 443 without adding a site to a local approval file. Private and mixed public/private DNS answers are rejected.
- Compare X25519 and X25519MLKEM768 in two separate TLS 1.3 connections.
- Inspect hostname verification, server authentication and the certificate path trusted by the image. The native Mac launcher retains its pinned-root policy.

## Validation and limits

[Release workflow](https://github.com/AutomateFunStuff/tls-reality-lab/actions/runs/53014142688) passed secret scanning and both Linux architecture jobs. The published image passed dashboard, health, preview and input restriction checks on Apple Silicon. Windows desktop testing remains unconfirmed.

The lab makes no remote HTTP request. It does not assess revocation, application security, older TLS versions or overall post-quantum readiness.

Multi-platform index digest: `sha256:5f49b5e2d8f56220f5ac8db8e7e9e11135fc96434c0174df020975dbaf68fe50`.
