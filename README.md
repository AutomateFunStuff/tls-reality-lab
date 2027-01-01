![TLS Reality Lab — See what’s behind the padlock. Hybrid TLS 1.3 combines X25519 and ML-KEM-768.](docs/images/tls-reality-lab.png)

[![Container checks](https://github.com/AutomateFunStuff/tls-reality-lab/actions/workflows/container.yml/badge.svg?branch=main)](https://github.com/AutomateFunStuff/tls-reality-lab/actions/workflows/container.yml)
[![Release candidate](https://img.shields.io/badge/release-v1.1.0--rc.1-5ee4f2)](https://github.com/AutomateFunStuff/tls-reality-lab/releases/tag/v1.1.0-rc.1)
[![Docker platforms](https://img.shields.io/badge/docker-amd64%20%7C%20arm64-326ce5)](docs/docker.md)
[![License MIT](https://img.shields.io/badge/license-MIT-96d5ae)](LICENSE)

# TLS Reality Lab

**Can a TLS connection use post-quantum key exchange and still authenticate the server with an RSA or ECDSA signature?** Yes. Run two TLS 1.3 handshakes against the same hostname and compare the negotiated group, peer signature and verified certificate chain side by side.

Use **Live TLS** to check a public HTTPS site from your own machine. Open **Learning Lab** for simulated handshakes you can explore offline.

[Docker guide](docs/docker.md) · [Release notes](docs/release-v1.1.0-rc.1.md) · [Report an issue](https://github.com/AutomateFunStuff/tls-reality-lab/issues/new)

[**Try the interactive demo in your browser**](https://automatefunstuff.github.io/tls-reality-lab/) · [See all seven dashboard views](docs/live-demo.md) · [Watch the 24-second demo](docs/images/tls-demo.gif)

## Run the published image

Use Docker Engine on Linux or Docker Desktop in Linux container mode on macOS or Windows. Docker selects the build for x86-64 or ARM64. You only need Docker and a browser.

Copy this command into Terminal or PowerShell. It downloads the image and runs it in the foreground.

```sh
docker run --rm --init --read-only --cap-drop=ALL --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m --pids-limit 96 --memory 512m -p 127.0.0.1:8080:8080 ghcr.io/automatefunstuff/tls-reality-lab:v1.1.0-rc.1
```

Open **[http://127.0.0.1:8080](http://127.0.0.1:8080)**. Keep the terminal open while you use the lab. Press Ctrl+C to stop and remove the container. Keep the port bound to loopback.

## What changed between two connections?

In these two runs against `example.com`, the key exchange changed from X25519 to X25519MLKEM768. Both connections used ECDSA P-256 for authentication and presented the same leaf certificate. Your results can vary.

[![Side-by-side TLS 1.3 results with the negotiated group highlighted](docs/images/comparison.png)](docs/live-demo.md)

<details>
<summary>Watch the 24-second walkthrough</summary>

<img src="docs/images/tls-demo.gif" width="540" alt="Six slides explain the hybrid exchange, ECDSA signature, trust path and comparison.">

[Read the walkthrough with full-size screenshots](docs/live-demo.md)

</details>

## Try your first connection

1. Open **Live TLS** and keep the demo URL or paste an HTTPS URL you are authorized to check. The browser extracts the hostname and discards the path, query and fragment before sending the request.
2. Select **Preview** to check the input offline. Choose **Classical** and **Run handshake** for one live connection on port 443.
3. Read **Overview**, then open **Certificates** to compare what the server sent with the path OpenSSL verified.
4. Select **Compare with hybrid** and run the second handshake. Look for `X25519MLKEM768` in **Comparison**. The server can still authenticate with RSA or ECDSA. A failed connection leaves hybrid support uncertain.

For a local source build, see [Build from source](docs/docker.md#from-source). Use one installation at a time on port 8080.

## Choose a workspace

| Live TLS | Learning Lab |
| --- | --- |
| Enter a public HTTPS URL in Docker or an approved origin on the native launcher and inspect the resulting connection. | Explore example handshakes, negotiation, security, certificates, protocol differences, failures and PQC. |
| One explicit run requests one TLS 1.3 handshake. Comparison needs a second run. | Simulations stay separate from live evidence. |
| Inspect the peer chain and the verified path independently. | Experiment with scenarios without connecting to their example hosts. |

## Read the result

- **Negotiation** explains the cipher suite, transcript hash, selected group and peer signature.
- **Handshake** illustrates a typical exchange using the result. Packet timing and message order are not captured.
- **Security and Certificates** explain hostname verification, leaf validity, extensions and the path ending at the selected anchor.
- **PQC** separates hybrid X25519MLKEM768 key establishment from server authentication. An RSA or ECDSA signature is still classical.
- **Comparison** compares two TLS 1.3 connections. Certificates can change between runs. A failed attempt produces no verified report.

## Scope and privacy

With the native launcher, only the X1 demo is enabled by default. An operator can configure up to 16 additional authorized HTTPS origins on port 443, each with a single pinned root. The app makes no HTTP request to the remote website. Live DNS queries and TLS connections can be observed by network operators and the destination.

Results stay in page memory across workspace switches. Use **Clear results** or reload to discard them. Local authorization and trust files persist. A verified path alone cannot establish revocation status, application safety, support for other TLS versions or overall post-quantum readiness.

## Documentation

- [Docker installation and FAQ](docs/docker.md)
- [Native Mac user guide and troubleshooting](docs/live-tls-guide.md)
- [Architecture and security boundaries](docs/local-architecture.md)
- [Release notes and validation](docs/release-v1.0.0.md)

<details>
<summary>Optional native Apple Silicon setup and developer tests</summary>

## Native macOS launcher (optional)

From the repository root, run `python3 scripts/lab.py`. Wait for **Lab ready** and open [Live TLS](http://127.0.0.1:5173/). **Preview** checks local URL policy without resolving the destination. **API online** only confirms the preview route.

To enable handshakes, stop the preview launcher with Ctrl+C and start `python3 scripts/lab.py --live`. Choose **Classical** and **Run handshake** for the default demo. To compare, choose **Compare with hybrid** and run the second connection. Ctrl+C stops both services.

## Native macOS installation

The reference Mac used Python 3.14.6, Node 24.24.0, npm 11.21.3 and Homebrew OpenSSL 3.6.2. Use Apple command-line developer tools with a working `/usr/bin/cc`. The native build expects OpenSSL under `/opt/homebrew/opt/openssl@3`. Ports 5173 and 8011 must be free. Dependency installation requires access to package registries.

```sh
npm ci
python3 -m venv backend/.venv
backend/.venv/bin/python -m pip install -r backend/requirements-dev.txt
backend/.venv/bin/python -m pip check
python3 scripts/lab.py
```

Preview and simulations are available before the live trust setup. Stop the launcher before continuing. For live mode, verify the local trust material.

```sh
backend/.venv/bin/python scripts/trust/build_candidate.py
backend/.venv/bin/python scripts/trust/check_anchors.py
```

The candidate policy pins the bytes of `/opt/homebrew/etc/ca-certificates/cert.pem`. A different Homebrew bundle can prevent live setup even on another Apple Silicon Mac. If the digest differs, stop and review the changed inventory. Do not simply substitute a new digest or disable verification. The builder writes a private candidate under `~/.tls-reality-lab` and leaves the system keychain unchanged.

## Backend integration tests

From the repository root, compile the test helpers after creating or replacing the virtual environment, changing native sources or upgrading OpenSSL.

```sh
backend/.venv/bin/python scripts/build_test_helpers.py
(cd backend && .venv/bin/python -m pytest -q)
```

The release checker builds these automatically in its temporary checkout. Keep the generated executables out of version control.

</details>
