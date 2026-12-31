"""Offline authorization for the local TLS client."""
import os
from pathlib import Path
import stat
from dataclasses import dataclass

from app.security.tls_anchor_pins import PINS
from app.security.url_validator import validate_url

X1_HOST = "valid.x1.test-certs.letsencrypt.org"
X1_ORIGIN = "https://" + X1_HOST
X1_ANCHOR = "ISRG Root X1"


@dataclass(frozen=True, slots=True)
class AuthorizedOrigin:
    origin: str
    hostname: str
    port: int
    anchor: str


# Optional local operator policy, separate from request data. Up to 16 exact
# origin and anchor pairs. No suffix matching, wildcards, URL credentials or port ranges.
ORIGIN_FILE = Path.home() / ".tls-reality-lab" / "authorized-origin.txt"


def configured_origins():
    try:
        folder = ORIGIN_FILE.parent.lstat()
        if (not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.geteuid()
                or stat.S_IMODE(folder.st_mode) != 0o700):
            return {}
        fd = os.open(ORIGIN_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                    or stat.S_IMODE(meta.st_mode) != 0o600 or not 0 < meta.st_size <= 8192):
                return {}
            data = stream.read(8193)
            if len(data) != meta.st_size:
                return {}
        lines = data.decode("ascii").removesuffix("\n").split("\n")
        if len(lines) > 16:
            return {}
        approved = {}
        for line in lines:
            value, separator, anchor = line.partition(" ")
            if not separator and len(lines) == 1:
                anchor = X1_ANCHOR  # Preserve the original single-origin format.
            if anchor not in PINS or value in approved or value == X1_ORIGIN:
                return {}
            target = validate_url(value)
            if target.scheme != "https" or target.port != 443 or target.normalized_url != value:
                return {}
            approved[value] = anchor
        return approved
    except (ValueError, OSError):
        pass
    return {}


def authorize_origin(raw_url: str) -> AuthorizedOrigin:
    """Apply the lab's exact origin policy before any DNS or trust-store access."""
    if type(raw_url) is not str:
        raise ValueError("INVALID_HTTPS_ORIGIN")
    try:
        target = validate_url(raw_url)
    except ValueError:
        raise ValueError("INVALID_HTTPS_ORIGIN") from None
    origin = target.normalized_url
    anchor = X1_ANCHOR if origin == X1_ORIGIN else configured_origins().get(origin)
    if target.scheme != "https" or target.port != 443 or anchor is None:
        raise ValueError("ORIGIN_NOT_AUTHORIZED")
    # Permit case normalization, explicit port 443 and the optional root slash.
    # Reject alternate spellings such as a trailing DNS dot.
    if raw_url.lower() not in (origin, origin + "/", origin + ":443", origin + ":443/"):
        raise ValueError("INVALID_HTTPS_ORIGIN")
    return AuthorizedOrigin(origin, target.hostname, 443, anchor)
