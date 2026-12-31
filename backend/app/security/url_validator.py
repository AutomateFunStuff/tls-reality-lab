import ipaddress
import re

from dataclasses import dataclass
from urllib.parse import urlsplit

from app.core.config import settings


# ==========================================
# 1. Validation Error
# ==========================================

class URLValidationError(ValueError):
    """Raised when a destination URL is invalid."""


# ==========================================
# 2. Validated Target
# ==========================================

@dataclass(frozen=True, slots=True)
class ValidatedURL:

    hostname: str

    port: int = 443

    scheme: str = "https"

    @property
    def normalized_url(self) -> str:

        return f"https://{self.hostname}"


# ==========================================
# 3. Hostname Security Policy
# ==========================================

HOSTNAME_LABEL = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)

BLOCKED_SUFFIXES = (

    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".corp",
    ".onion",
    ".test",
    ".invalid",
    ".example",
    ".arpa",

)

BLOCKED_HOSTNAMES = frozenset({

    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "instance-data",

})


# ==========================================
# 4. Hostname Validation
# ==========================================

def validate_hostname(hostname: str) -> str:

    if not isinstance(hostname, str):

        raise URLValidationError(
            "Invalid hostname."
        )

    if not hostname or not hostname.isascii():

        raise URLValidationError(
            "Invalid hostname."
        )

    normalized = hostname.lower()

    if normalized.endswith("."):

        normalized = normalized[:-1]

    if not normalized or len(normalized) > 253:

        raise URLValidationError(
            "Invalid hostname length."
        )

    # Direct IP addresses are not accepted.

    try:

        ipaddress.ip_address(normalized)

    except ValueError:

        pass

    else:

        raise URLValidationError(
            "Direct IP addresses are not allowed."
        )

    # Block local and special-use hostnames.

    if normalized in BLOCKED_HOSTNAMES:

        raise URLValidationError(
            "Restricted hostname."
        )

    if normalized.endswith(BLOCKED_SUFFIXES):

        raise URLValidationError(
            "Restricted hostname."
        )

    labels = normalized.split(".")

    if len(labels) < 2:

        raise URLValidationError(
            "A public DNS hostname is required."
        )

    for label in labels:

        if not HOSTNAME_LABEL.fullmatch(label):

            raise URLValidationError(
                "Invalid DNS hostname."
            )

    # Reject ambiguous numeric hostnames,
    # including alternative IP representations.

    if not any(
        character.isalpha()
        for character in labels[-1]
    ):

        raise URLValidationError(
            "Invalid top-level domain."
        )

    if all(
        re.fullmatch(
            r"(?:[0-9]+|0x[0-9a-f]+)",
            label,
        )
        for label in labels
    ):

        raise URLValidationError(
            "Ambiguous numeric hostname."
        )

    return normalized


# ==========================================
# 5. URL Validation
# ==========================================

def validate_url(raw_url: str) -> ValidatedURL:

    if not isinstance(raw_url, str):

        raise URLValidationError(
            "URL must be a string."
        )

    if not raw_url:

        raise URLValidationError(
            "URL is required."
        )

    if len(raw_url) > settings.max_url_length:

        raise URLValidationError(
            "URL exceeds maximum length."
        )

    if not raw_url.isascii():

        raise URLValidationError(
            "Only ASCII URLs are accepted."
        )

    # Reject whitespace and control characters
    # before urllib can normalize them.

    if any(
        ord(character) <= 32
        or ord(character) == 127
        for character in raw_url
    ):

        raise URLValidationError(
            "Invalid URL characters."
        )

    # Reject ambiguous or unnecessary URL fields.

    if any(
        character in raw_url
        for character in ("\\", "%", "?", "#")
    ):

        raise URLValidationError(
            "Unsupported URL characters."
        )

    try:

        parsed = urlsplit(raw_url)

        hostname = parsed.hostname

        port = parsed.port

    except ValueError:

        raise URLValidationError(
            "Malformed URL."
        ) from None

    if parsed.scheme.lower() != "https":

        raise URLValidationError(
            "Only HTTPS URLs are allowed."
        )

    if not parsed.netloc or not hostname:

        raise URLValidationError(
            "Hostname is required."
        )

    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):

        raise URLValidationError(
            "URL credentials are not allowed."
        )

    if "[" in parsed.netloc or "]" in parsed.netloc:

        raise URLValidationError(
            "Direct IP addresses are not allowed."
        )

    # Require a canonical authority format.

    authority = parsed.netloc.lower()

    if authority not in (
        hostname.lower(),
        f"{hostname.lower()}:443",
    ):

        raise URLValidationError(
            "Invalid URL authority."
        )

    if port is None:

        port = settings.allowed_tls_port

    if port != settings.allowed_tls_port:

        raise URLValidationError(
            "Only TCP port 443 is allowed."
        )

    # TLS scanning does not require HTTP paths.

    if parsed.path not in ("", "/"):

        raise URLValidationError(
            "Only website origin URLs are allowed."
        )

    normalized_hostname = validate_hostname(
        hostname
    )

    return ValidatedURL(

        hostname=normalized_hostname,

        port=port,

    )
