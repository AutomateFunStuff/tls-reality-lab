"""Single-user container entry point. Publish only to host loopback."""
import hashlib
import json
from pathlib import Path
from threading import Lock
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.x1_local import Check, Evidence, MODES, Preview
from app.security.dns_resolver import resolve_public_destination
from app.security.public_native_destination import pin_public_native_destination
from app.security.url_validator import validate_url
from app.services import tls_public_native_executor as native
from app.services.bounded_process import ProcessTimeoutError, run_bounded_process
from app.services.scan_budget import ScanBudget, ScanBudgetConfig

HOSTS = {"localhost:8080", "127.0.0.1:8080"}
TRUST = "Web PKI"


def target_for(url):
    target = validate_url(url)
    if (target.scheme != "https" or target.port != 443 or
            url.lower() != target.normalized_url or not target.hostname.split(".")[-1].isalpha()):
        raise ValueError("Invalid origin")
    return target


def report(evidence, roots, group):
    records = evidence["certificate_evidence"]
    fp = records["verified_chain"][-1]["certificate"]["sha256_fingerprint"]
    if fp not in roots or evidence["ca_certificate_count"] != len(roots):
        raise ValueError("Unrecognized anchor")
    fields = ("hostname", "port", "negotiated_protocol", "negotiated_group",
              "negotiated_cipher", "peer_signature_scheme", "verified_chain_length",
              "hostname_verification", "certificate_verification", "revocation_status")
    chains = {name: [{**row["certificate"], "extensions": dict(row["extensions"])}
                     for row in records[name]] for name in ("verified_chain", "peer_chain")}
    result = {**{key: evidence[key] for key in fields}, **chains,
              "anchor": TRUST + "/" + fp, "requested_group": group,
              "hybrid_key_exchange": group == "X25519MLKEM768", "overall_pqc_readiness": "NOT_ASSESSED"}
    return Evidence.model_validate_json(json.dumps(result))


def connect(folder, manifest, target, group):
    try:
        pin = pin_public_native_destination(resolve_public_destination(target.normalized_url))
        if pin.hostname != target.hostname or pin.port != 443:
            raise ValueError("Destination changed")
    except ValueError:
        raise HTTPException(422, "PUBLIC_DNS_REQUIRED") from None
    budget = ScanBudget(ScanBudgetConfig(max_probes=1))
    with budget.probe() as allocation:
        result = run_bounded_process((str(folder / "client"), pin.ip_address, pin.hostname, group),
                                     timeout=allocation.timeout_seconds,
                                     max_output_bytes=native.MAX_NATIVE_OUTPUT_BYTES)
    if result.returncode or result.stderr:
        reason = {b"CERTIFICATE_VERIFICATION_FAILED\n": "CERTIFICATE_VERIFICATION_FAILED",
                  b"DEADLINE_EXCEEDED\n": "HANDSHAKE_TIMEOUT",
                  b"CA_TRUST_FAILED\n": "ANCHOR_UNAVAILABLE"}.get(result.stderr, "HANDSHAKE_NOT_CONFIRMED")
        raise HTTPException(502, reason)
    validated = native.parse_public_native_output(result.stdout, pin, group, manifest["digest"])
    return report(validated, manifest["roots"], group)


def create_app(folder=Path("/opt/tls-lab")):
    manifest = json.loads((folder / "roots.json").read_text())
    if (hashlib.sha256((folder / "roots.pem").read_bytes()).hexdigest() != manifest["digest"]
            or not (folder / "client").is_file() or not 1 <= len(manifest["roots"]) <= 256):
        raise RuntimeError("Invalid native installation")
    api = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    lock = Lock()
    last = float("-inf")

    @api.middleware("http")
    async def guard(request: Request, call_next):
        headers = request.headers
        host = headers.get("host")
        if host not in HOSTS or len(headers.getlist("host")) != 1:
            return JSONResponse({"detail": "LOCAL_ONLY"}, 403)
        if request.method == "POST":
            if (headers.getlist("origin") != ["http://" + host] or
                    headers.get("sec-fetch-site", "same-origin") != "same-origin"):
                return JSONResponse({"detail": "LOCAL_ONLY"}, 403)
            if headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                return JSONResponse({"detail": "JSON_REQUIRED"}, 415)
            size = headers.get("content-length", "")
            if ("transfer-encoding" in headers or len(headers.getlist("content-length")) != 1 or
                    not size.isascii() or not size.isdigit() or len(size) > 4 or int(size) > 4096):
                return JSONResponse({"detail": "BOUNDED_BODY_REQUIRED"}, 413)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'none'")
        return response

    @api.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return JSONResponse({"detail": "INVALID_REQUEST"}, 422)

    @api.get("/healthz")
    def health():
        return {"status": "ok"}

    @api.post("/api/tls/handshake", response_model=Preview | Evidence)
    def handshake(check: Check):
        nonlocal last
        try:
            target = target_for(check.url)
        except ValueError:
            raise HTTPException(422, "INVALID_HTTPS_ORIGIN") from None
        if check.mode == "preview":
            return Preview(origin=target.normalized_url, anchor=TRUST)
        if not lock.acquire(blocking=False):
            raise HTTPException(429, "BUSY")
        try:
            now = time.monotonic()
            if now - last < 2:
                raise HTTPException(429, "BUSY")
            last = now
            return connect(folder, manifest, target, MODES[check.mode][1])
        except ProcessTimeoutError:
            raise HTTPException(504, "HANDSHAKE_TIMEOUT") from None
        except (ValueError, RuntimeError, OSError, KeyError):
            raise HTTPException(502, "HANDSHAKE_NOT_CONFIRMED") from None
        finally:
            lock.release()

    api.mount("/", StaticFiles(directory=folder / "web", html=True), name="web")
    return api
