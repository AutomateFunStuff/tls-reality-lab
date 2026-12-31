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

Once the maintainer makes the GitHub package public, replace OWNER with the lowercase GitHub account or organization. Choose the published version you intend to run. This single command works in PowerShell and Unix shells.

```sh
docker run --rm --init --read-only --cap-drop=ALL --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m --pids-limit 96 --memory 512m -p 127.0.0.1:8080:8080 ghcr.io/OWNER/tls-reality-lab:v1.1.0-rc.1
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

## Maintainer release

Run `docker build --target test .`, start Compose and run `python3 scripts/check_container.py` from the host. The script checks offline preview and request restrictions. Manually verify a live classical connection to the demo, compare hybrid and inspect both chains. Confirm an unrelated authorized public site works without configuration. Stop Compose. Run frontend lint and the native test suite separately.

Review all tracked files for sensitive content and third-party licensing before publishing. Use a fresh snapshot if keeping local development history private. These commands assume a reviewed and committed working tree on macOS, GitHub CLI signed into the intended account, and a new repository name. The new repository will be public. Keep this checkout for future releases.

```sh
cd ~/Projects/tls-reality-lab
git archive --format=zip -o ../tls-release-source.zip HEAD
unzip -q ../tls-release-source.zip -d ../tls-reality-lab-public
cd ../tls-reality-lab-public
git init -b main
git add .
git diff --cached --check
git status --short
gh auth status
```

After reviewing the staged content, publish the snapshot.

```sh
git commit -m "Release TLS Reality Lab Docker edition"
gh repo create tls-reality-lab --public --source=. --remote=origin --push
```

Wait for both native Linux jobs to pass on main. A main push only verifies. A v1.1.* tag starts another verification and publishes architecture images to GitHub Container Registry. The versioned multi-platform image is assembled only after both jobs succeed. Ensure Actions has package write access.

```sh
git tag -a v1.1.0-rc.1 -m "First Docker release candidate"
git push origin v1.1.0-rc.1
```

Check the workflow summary, make the container package public in GitHub package settings, and test the pull from a clean machine without registry credentials. Replace OWNER in the install example with the actual namespace. Verify Windows, macOS and Linux startup before calling the release stable. Third-party components retain their own licenses. The public CA list is derived from certifi (Mozilla Public License 2.0, https://github.com/certifi/python-certifi).
