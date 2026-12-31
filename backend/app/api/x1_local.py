"""Local pinned-root API. Run one worker on 127.0.0.1:8011 with proxy headers disabled."""
import os
from pathlib import Path
import sys
from threading import Lock
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from app.security.tls_anchor_pins import PINS
from app.security.tls_origin_policy import X1_ANCHOR, X1_HOST, authorize_origin
from app.services.tls_public_chains import validate_extensions, validate_metadata
from app.services.bounded_process import ProcessTimeoutError, run_bounded_process

SCRIPT = Path(__file__).resolve().parents[3] / "scripts/trust/x1_handshake.py"
MODES = {"classical": ("--connect-x1-once", "X25519"),
         "hybrid": ("--connect-x1-hybrid-once", "X25519MLKEM768")}
AUTHORITIES = {"127.0.0.1:8011", "localhost:8011"}


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Check(StrictModel):
    url: str = Field(min_length=1, max_length=2048)
    mode: Literal["preview", "classical", "hybrid"] = "preview"


class Preview(StrictModel):
    mode: Literal["preview"] = "preview"
    origin: str
    anchor: str
    authorization: Literal["ALLOWED"] = "ALLOWED"
    dns_performed: Literal[False] = False
    handshake_performed: Literal[False] = False


# DER fingerprint of the same self-signed X1 anchor checked by check_x1.py.
X1_DER = "96BCEC06264976F37460779ACF28C5A7CFE8A3C0AAE11A8FFCEE05C0BDDF08C6"


class Extensions(StrictModel):
    basic_constraints_present: bool
    basic_constraints_critical: bool | None
    basic_constraints_ca: bool | None
    path_length_constraint: int | None
    openssl_ca_classification: int
    key_usage_present: bool
    key_usage_critical: bool | None
    digital_signature: bool | None
    key_cert_sign: bool | None
    crl_sign: bool | None
    extended_key_usage_present: bool
    extended_key_usage_critical: bool | None
    extended_key_usage_oids: list[str] | None


class Certificate(StrictModel):
    extensions: Extensions
    version: int
    subject: str | None
    issuer: str | None
    common_name: str | None
    serial_number: str
    sha256_fingerprint: str = Field(pattern=r"^[A-F0-9]{64}$")
    not_before: str
    not_after: str
    public_key_algorithm: str
    public_key_bits: int | None
    public_key_security_bits: int | None
    public_key_curve: str | None
    signature_algorithm: str
    dns_sans: list[str]
    ip_sans: list[str]


class Evidence(StrictModel):
    peer_chain: list[Certificate] = Field(min_length=1, max_length=10)
    verified_chain: list[Certificate] = Field(min_length=2, max_length=10)
    hostname: str
    port: Literal[443]
    negotiated_protocol: Literal["TLSv1.3"]
    negotiated_group: str
    negotiated_cipher: str
    peer_signature_scheme: str | None
    verified_chain_length: int = Field(ge=1, le=10)
    hostname_verification: Literal["VERIFIED"]
    certificate_verification: Literal["VERIFIED"]
    revocation_status: Literal["NOT_ASSESSED"]
    anchor: str
    requested_group: str
    hybrid_key_exchange: bool
    overall_pqc_readiness: Literal["NOT_ASSESSED"]


def check_paths(evidence, anchor=X1_ANCHOR):
    expected = X1_DER if anchor == X1_ANCHOR else PINS[anchor][0].upper()
    verified, peer = evidence.verified_chain, evidence.peer_chain
    if (len(verified) != evidence.verified_chain_length or peer[0] != verified[0]
            or verified[-1].sha256_fingerprint != expected):
        raise ValueError("Certificate path mismatch")
    known = {}
    for chain in (verified, peer):
        seen = set()
        for index, cert in enumerate(chain):
            validate_metadata(cert.model_dump())
            validate_extensions(cert.extensions.model_dump(), index == 0, chain is verified and index > 0)
            key = cert.sha256_fingerprint
            if key in seen or known.setdefault(key, cert) != cert:
                raise ValueError("Conflicting certificate data")
            seen.add(key)


class TrustFailure(ValueError):
    pass


def execute(origin, mode):
    target = authorize_origin(origin)
    flag, group = MODES[mode]
    result = run_bounded_process(
        (sys.executable, "-I", str(SCRIPT), "--json-only", "--url", origin, flag),
        timeout=45, max_output_bytes=262144)
    if result.returncode or result.stderr:
        if result.returncode and not result.stdout:
            if result.stderr in (b"Stopped: ANCHOR_UNAVAILABLE\n", b"Stopped: TRUST_FAILED\n"):
                raise TrustFailure("ANCHOR_UNAVAILABLE")
            if result.stderr == b"Stopped: VERIFICATION_FAILED\n":
                raise TrustFailure("CERTIFICATE_VERIFICATION_FAILED")
        raise ValueError("X1 client failed")
    evidence = Evidence.model_validate_json(result.stdout)
    if (evidence.hostname != target.hostname or evidence.anchor != target.anchor or
            evidence.requested_group != group or evidence.negotiated_group.lower() != group.lower()
            or evidence.hybrid_key_exchange != (mode == "hybrid")):
        raise ValueError("Unbound X1 result")
    check_paths(evidence, target.anchor)
    return evidence


def error(status, reason):
    return JSONResponse({"detail": reason}, status_code=status, headers={"Cache-Control": "no-store"})


def create_app():
    service = FastAPI(title="TLS Reality Lab · Local TLS", version="1.0.0",
                      docs_url=None, redoc_url=None)
    enabled = os.environ.get("TLS_LAB_X1_LIVE") == "1"
    busy = Lock()

    @service.middleware("http")
    async def local_only(request: Request, call_next):
        host = request.headers.get("host")
        origins = request.headers.getlist("origin")
        if (not request.client or request.client.host != "127.0.0.1"
                or host not in AUTHORITIES or len(request.headers.getlist("host")) != 1
                or (origins and origins != ["http://" + host])):
            return error(403, "LOCAL_ONLY")
        if request.method == "POST":
            if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                return error(415, "JSON_REQUIRED")
            size = request.headers.get("content-length", "")
            if ("transfer-encoding" in request.headers or len(request.headers.getlist("content-length")) != 1
                    or not size.isascii() or not size.isdigit() or len(size) > 4 or int(size) > 4096):
                return error(413, "BOUNDED_BODY_REQUIRED")
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @service.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        return error(422, "INVALID_REQUEST")

    @service.post("/api/tls/handshake", response_model=Preview | Evidence)
    def handshake(check: Check):
        try:
            target = authorize_origin(check.url)
        except ValueError as exc:
            status = 403 if str(exc) == "ORIGIN_NOT_AUTHORIZED" else 422
            raise HTTPException(status, str(exc)) from None
        if check.mode == "preview":
            return Preview(origin=target.origin, anchor=target.anchor)
        if not enabled:
            raise HTTPException(403, "LIVE_DISABLED")
        if not busy.acquire(blocking=False):
            raise HTTPException(429, "BUSY")
        try:
            return execute(target.origin, check.mode)
        except TrustFailure as exc:
            return error(502, str(exc))
        except ProcessTimeoutError:
            raise HTTPException(504, "HANDSHAKE_TIMEOUT") from None
        except (OSError, ValueError, RuntimeError):
            raise HTTPException(502, "HANDSHAKE_NOT_CONFIRMED") from None
        finally:
            busy.release()

    return service


app = create_app()
