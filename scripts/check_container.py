"""Check the published loopback port without contacting any target."""
import http.client
import json
import time

BASE = "http://127.0.0.1:8080"


def request(path, status, url=None, origin=BASE):
    connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=3)
    try:
        if url is None:
            connection.request("GET", path)
        else:
            connection.request("POST", path, json.dumps({"url": url, "mode": "preview"}),
                               {"Origin": origin, "Content-Type": "application/json"})
        response = connection.getresponse()
        body = response.read()
        if response.status != status:
            raise RuntimeError(f"{path} expected {status}, received {response.status}")
        return body
    finally:
        connection.close()


for attempt in range(30):
    try:
        if json.loads(request("/healthz", 200)) == {"status": "ok"}:
            break
    except (OSError, http.client.HTTPException):
        pass
    time.sleep(1)
else:
    raise SystemExit("Lab unavailable. Check docker compose logs lab.")
if b"<script" not in request("/", 200):
    raise SystemExit("Dashboard missing")
route = "/api/tls/handshake"
url = "https://example.org"
if json.loads(request(route, 200, url)) != dict(mode="preview", origin=url, anchor="Web PKI",
        authorization="ALLOWED", dns_performed=False, handshake_performed=False):
    raise SystemExit("Unexpected preview response")
for invalid in ["https://127.0.0.1", "https://user@example.org", "http://example.org", url + ":8443"]:
    request(route, 422, invalid)
request(route, 403, url, "https://example.org")
print("PASS: local dashboard, health, offline preview and request restrictions")
