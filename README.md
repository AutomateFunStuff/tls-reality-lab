# TLS Reality Lab

Explore one TLS 1.3 connection, from the requested key exchange to the certificate that identifies the server. The local dashboard explains what OpenSSL verified, which algorithms were negotiated and what the result leaves unknown.

## Start with Docker

Use Docker with Linux containers and Compose v2 on Linux, macOS or Windows. Builds target x86-64 and ARM64. From the extracted project directory run

```sh
docker compose up --build -d
docker compose ps
```

Open [Live TLS](http://127.0.0.1:8080/). Paste a public HTTPS URL, select **Preview** to check its format offline, then **Run handshake** to connect. Only the hostname on port 443 is tested. The site must support TLS 1.3 and the selected group. No per-site setup is needed. Stop with `docker compose down`.

Read the [Docker guide](docs/docker.md) for the prebuilt image command, privacy limits, troubleshooting and release procedure. Keep the lab on loopback. Project code is under the [MIT license](LICENSE).

## Choose a workspace

| Live TLS | Learning Lab |
| --- | --- |
| Enter a public HTTPS URL in Docker or an approved origin on the native launcher and inspect the resulting connection. | Explore example handshakes, negotiation, security, certificates, protocol differences, failures and PQC. |
| One explicit run requests one TLS 1.3 handshake. Comparison needs a second run. | Simulations stay separate from live evidence. |
| Inspect the peer chain and the verified path independently. | Experiment with scenarios without connecting to their example hosts. |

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

- [User guide and troubleshooting](docs/live-tls-guide.md)
- [Architecture and security boundaries](docs/local-architecture.md)
- [Release notes and validation](docs/release-v1.0.0.md)

## Backend integration tests

From the repository root, compile the test helpers after creating or replacing the virtual environment, changing native sources or upgrading OpenSSL.

```sh
backend/.venv/bin/python scripts/build_test_helpers.py
(cd backend && .venv/bin/python -m pytest -q)
```

The release checker builds these automatically in its temporary checkout. Keep the generated executables out of version control.
