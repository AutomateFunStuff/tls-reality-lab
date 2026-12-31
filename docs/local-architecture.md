# Local architecture and security boundaries

## One request

1. React sends the URL and action to the same-origin Vite proxy. The browser omits credentials. The proxy checks the loopback peer, host, request method and origin before forwarding to FastAPI.
2. FastAPI checks request size, JSON type, fields and local access. The origin policy accepts the fixed X1 demo or an exact operator-approved entry. The browser cannot choose a trust anchor in the request. Preview stops here.
3. A live action requires the opt-in flag and an available single-worker lock. The API starts a bounded Python child. Its trust preflight reconstructs and checks the local candidate, selects one pinned certificate and verifies it in isolation.
4. The resolver checks the destination and the client pins one permitted address. The hostname remains the identity used for server selection and certificate checks. The compiled native wrapper binds the destination, group and single-root bundle digest.
5. The native OpenSSL client attempts one TLS 1.3 handshake. It collects negotiation and path evidence before freeing the session. The parser and API check the requested group, identity, chain consistency and expected root. No automatic group or trust fallback occurs.
6. The browser checks the result against the requested origin and group and checks the reported root against the path. All live sections share this result. The local health indicator sends preview requests only.

## Trust and failure handling

The trust boundary is the local account running the app. The local API does not authenticate other processes running on the same machine. Keep it on loopback, use one worker, and do not expose the development proxy through a tunnel or reverse proxy.

The installed candidate is an inventory. The default demo uses ISRG Root X1. Other sites need explicit approval of a hostname and one of the supported pins. Inspect changes to source and candidate digests, exclusions, root fingerprints and the independent certificate inventory before updating policy. Never ship a private authorization file, PEM bundle or TLS key log with a release.

| Observation | What it means |
| --- | --- |
| Preview allowed | URL policy accepted the input. No remote identity has been checked. |
| Root preflight passed | The named certificate is locally available and passed isolated checks. |
| Live verification passed | One connection verified for a particular hostname and pinned root. |
| Timeout or unconfirmed handshake | The cause is unresolved. Do not infer absent hybrid support. |
| Short-lived leaf | Check the issuance window and renewal schedule before treating it as an incident. |

## Maintenance

The native executable is built for an individual run. The launcher uses Vite locally even after a production build. The built frontend alone cannot perform live checks. The package lock covers frontend dependencies. Python requirements are not fully pinned, so clean installs may resolve different packages. Verify both environments again after dependency changes.
