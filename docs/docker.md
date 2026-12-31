# Docker edition

Run a personal copy locally. Docker builds the React dashboard, compiles the OpenSSL client for the target Linux CPU and serves the dashboard and API together. The runtime runs as UID 10001. No Homebrew paths, host compilers, API tokens, bind mounts or host certificate stores are required.

## From source

Install Docker Engine with Compose v2 on Linux, or Docker Desktop using Linux containers on Windows or macOS. Download and extract the repository, open a terminal there and run these commands in PowerShell or a Unix shell.

```sh
docker compose up --build -d
docker compose ps
```

Open [the dashboard](http://127.0.0.1:8080/). Stop with `docker compose down`. The first build downloads dependencies. To refresh dependencies and the CA inventory, use `docker compose build --pull --no-cache` followed by `docker compose up -d`.

## From a published release

Use the following command in PowerShell or a Unix shell.

```sh
docker run --rm --init --read-only --cap-drop=ALL --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m --pids-limit 96 --memory 512m -p 127.0.0.1:8080:8080 ghcr.io/automatefunstuff/tls-reality-lab:v1.1.0-rc.1
```

Open the same dashboard. Ctrl+C stops the foreground container. Docker selects linux/amd64 or linux/arm64. Windows requires a Linux container engine.

## What happens to a URL?

1. Paste an HTTPS URL for a site you have permission to check. Use an ASCII DNS name on port 443. The browser drops the path, query and fragment. Avoid pasting secrets.
2. Preview checks syntax locally. It does not check DNS, ownership, trust or availability.
3. Run handshake resolves the hostname and rejects restricted or mixed public/private answers. The client selects one validated address and retains the hostname for SNI and verification. DNS and TLS traffic are visible on the network. No HTTP page is requested and no redirect is followed.
4. Classical requests X25519. Hybrid requests X25519MLKEM768. Each click requests one TLS 1.3 connection with no automatic fallback. Allow two seconds between starts. A failed hybrid connection alone cannot establish a site's capabilities.
5. OpenSSL verifies the hostname and chain using public roots from certifi at build time. The image records the bundle digest and the dashboard checks the verified root fingerprint against the same inventory. Private enterprise roots and the Mac launcher's site pins are separate. Dependencies and trust inventory can change on rebuild.
6. Tabs reuse the result in page memory. Comparison requires another run. Clear results or reload to discard evidence. The lab does not assess revocation, website content, application safety or overall quantum readiness.

## Troubleshooting

- If startup fails, check `docker compose logs lab`. Stop any earlier lab on port 8080. Use the exact loopback URL above. The container accepts only localhost or 127.0.0.1 on that port.
- For a certificate failure check the host clock, intermediate chain and any enterprise TLS interception. Keep verification on. Some sites cannot complete this specific handshake.
- Keep the host binding at 127.0.0.1. The service has no user authentication. Do not expose it through a public server, reverse proxy or shared Docker network. Host and Origin checks help protect the local browser. They do not authenticate network clients. Use a trusted Docker host and network.
- The existing native Mac launcher retains its own per-site authorization and root policy. Its setup guide covers that mode only.

## Frequently asked questions

**Can I verify which image I downloaded?**

Run `docker buildx imagetools inspect ghcr.io/automatefunstuff/tls-reality-lab:v1.1.0-rc.1`. The release candidate's multi-platform index digest is `sha256:5f49b5e2d8f56220f5ac8db8e7e9e11135fc96434c0174df020975dbaf68fe50`. To pin that exact image, replace `:v1.1.0-rc.1` in the run command with `@sha256:5f49b5e2d8f56220f5ac8db8e7e9e11135fc96434c0174df020975dbaf68fe50`.

**Why does the log show 0.0.0.0?**

That is the listening address inside the container. The command above publishes only to host loopback. Check `docker ps` for `127.0.0.1:8080->8080/tcp`.

**Can I use the lab offline?**

After downloading the image, use Learning Lab for simulations or Preview for input validation. Live checks need working DNS and outbound TCP 443.

**What if I already have a container running?**

Open the existing dashboard first. If switching from Compose, run `docker compose down` in the project directory. For a named background container started with `--name tls-reality-lab`, use `docker stop tls-reality-lab` and `docker start tls-reality-lab` to stop and resume it.

## Notices

The application uses the MIT license. Third-party components retain their licenses. The public CA list comes from [certifi](https://github.com/certifi/python-certifi) under the Mozilla Public License 2.0.
