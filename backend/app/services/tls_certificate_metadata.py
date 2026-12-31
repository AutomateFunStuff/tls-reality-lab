import ipaddress
import re
import unicodedata

from dataclasses import dataclass, asdict
from datetime import datetime, timezone

from app.services.tls_certificate_policy import (
    classify_public_key,
    classify_certificate_signature,
    normalize_algorithm_identifier,
)


# ==========================================
# 1. Security Limits
# ==========================================

MAX_IDENTITY_LENGTH = 2048
MAX_COMMON_NAME_LENGTH = 253
MAX_SAN_ENTRIES = 100
MAX_CHAIN_CERTIFICATES = 10
MAX_PUBLIC_KEY_BITS = 1048576
MAX_SERIAL_LENGTH = 128

HEX_PATTERN = re.compile(
    r"[0-9a-fA-F]+",
    re.ASCII,
)

DNS_LABEL_PATTERN = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
    r"[A-Za-z0-9])?",
    re.ASCII,
)

UTC_TIME_PATTERN = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
    re.ASCII,
)


class CertificateMetadataError(ValueError):
    pass


# ==========================================
# 2. Text Validation
# ==========================================

def validate_text(value, max_length):

    if type(value) is not str:

        raise CertificateMetadataError(
            "INVALID_TEXT_TYPE"
        )

    if not value or len(value) > max_length:

        raise CertificateMetadataError(
            "INVALID_TEXT_LENGTH"
        )

    if any(
        unicodedata.category(character).startswith("C")
        for character in value
    ):

        raise CertificateMetadataError(
            "UNSAFE_TEXT_CHARACTER"
        )

    return value


def validate_optional_text(value, max_length):

    if value is None:

        return None

    return validate_text(value, max_length)


# ==========================================
# 3. Certificate Identifiers
# ==========================================

def validate_serial_number(value):

    if (
        type(value) is not str
        or not 1 <= len(value) <= MAX_SERIAL_LENGTH
        or HEX_PATTERN.fullmatch(value) is None
    ):

        raise CertificateMetadataError(
            "INVALID_SERIAL_NUMBER"
        )

    return value.upper()


def validate_sha256_fingerprint(value):

    if (
        type(value) is not str
        or len(value) != 64
        or HEX_PATTERN.fullmatch(value) is None
    ):

        raise CertificateMetadataError(
            "INVALID_SHA256_FINGERPRINT"
        )

    return value.upper()


def validate_algorithm(value):

    if normalize_algorithm_identifier(value) is None:

        raise CertificateMetadataError(
            "INVALID_ALGORITHM_IDENTIFIER"
        )

    return value


# ==========================================
# 4. Certificate Validity
# ==========================================

def validate_utc_timestamp(value):

    if (
        type(value) is not str
        or UTC_TIME_PATTERN.fullmatch(value) is None
    ):

        raise CertificateMetadataError(
            "INVALID_UTC_TIMESTAMP"
        )

    try:

        parsed = datetime.strptime(
            value,
            "%Y-%m-%dT%H:%M:%SZ",
        )

    except ValueError:

        raise CertificateMetadataError(
            "INVALID_UTC_TIMESTAMP"
        ) from None

    return parsed.replace(
        tzinfo=timezone.utc
    )


# ==========================================
# 5. Subject Alternative Names
# ==========================================

def validate_dns_san(value):

    value = validate_text(
        value,
        MAX_COMMON_NAME_LENGTH,
    )

    if not value.isascii():

        raise CertificateMetadataError(
            "INVALID_DNS_SAN"
        )

    normalized = value.lower()

    candidate = normalized

    if candidate.startswith("*."):

        candidate = candidate[2:]

    labels = candidate.split(".")

    if (
        not labels
        or any(
            DNS_LABEL_PATTERN.fullmatch(label)
            is None
            for label in labels
        )
    ):

        raise CertificateMetadataError(
            "INVALID_DNS_SAN"
        )

    return normalized


def validate_ip_san(value):

    if (
        type(value) is not str
        or not value
        or len(value) > 45
        or "%" in value
    ):

        raise CertificateMetadataError(
            "INVALID_IP_SAN"
        )

    try:

        return str(
            ipaddress.ip_address(value)
        )

    except ValueError:

        raise CertificateMetadataError(
            "INVALID_IP_SAN"
        ) from None


def validate_san_collection(values, validator):

    if type(values) not in (list, tuple):

        raise CertificateMetadataError(
            "INVALID_SAN_COLLECTION"
        )

    if len(values) > MAX_SAN_ENTRIES:

        raise CertificateMetadataError(
            "SAN_LIMIT_EXCEEDED"
        )

    return tuple(
        dict.fromkeys(
            validator(value)
            for value in values
        )
    )


# ==========================================
# 6. Public-Key Metadata
# ==========================================

def validate_optional_positive_integer(
    value,
    maximum,
):

    if value is None:

        return None

    if (
        type(value) is not int
        or not 1 <= value <= maximum
    ):

        raise CertificateMetadataError(
            "INVALID_POSITIVE_INTEGER"
        )

    return value


# ==========================================
# 7. Strict Certificate Schema
# ==========================================

CERTIFICATE_FIELDS = frozenset({
    "version",
    "subject",
    "issuer",
    "common_name",
    "serial_number",
    "sha256_fingerprint",
    "not_before",
    "not_after",
    "public_key_algorithm",
    "public_key_bits",
    "public_key_security_bits",
    "public_key_curve",
    "signature_algorithm",
    "dns_sans",
    "ip_sans",
})


@dataclass(frozen=True, slots=True)
class CertificateMetadata:

    version: int
    subject: str | None
    issuer: str | None
    common_name: str | None
    serial_number: str
    sha256_fingerprint: str
    not_before: str
    not_after: str
    public_key_algorithm: str
    public_key_bits: int | None
    public_key_security_bits: int | None
    public_key_curve: str | None
    signature_algorithm: str
    dns_sans: tuple[str, ...]
    ip_sans: tuple[str, ...]

    def __post_init__(self):

        if (
            type(self.version) is not int
            or self.version not in (1, 2, 3)
        ):

            raise CertificateMetadataError(
                "INVALID_CERTIFICATE_VERSION"
            )

        normalized = {
            "subject": validate_optional_text(
                self.subject,
                MAX_IDENTITY_LENGTH,
            ),
            "issuer": validate_optional_text(
                self.issuer,
                MAX_IDENTITY_LENGTH,
            ),
            "common_name": validate_optional_text(
                self.common_name,
                MAX_COMMON_NAME_LENGTH,
            ),
            "serial_number": validate_serial_number(
                self.serial_number
            ),
            "sha256_fingerprint":
                validate_sha256_fingerprint(
                    self.sha256_fingerprint
                ),
            "public_key_algorithm":
                validate_algorithm(
                    self.public_key_algorithm
                ),
            "signature_algorithm":
                validate_algorithm(
                    self.signature_algorithm
                ),
            "public_key_bits":
                validate_optional_positive_integer(
                    self.public_key_bits,
                    MAX_PUBLIC_KEY_BITS,
                ),
            "public_key_security_bits":
                validate_optional_positive_integer(
                    self.public_key_security_bits,
                    1024,
                ),
            "public_key_curve": (
                None
                if self.public_key_curve is None
                else validate_algorithm(
                    self.public_key_curve
                )
            ),
            "dns_sans": validate_san_collection(
                self.dns_sans,
                validate_dns_san,
            ),
            "ip_sans": validate_san_collection(
                self.ip_sans,
                validate_ip_san,
            ),
        }

        not_before = validate_utc_timestamp(
            self.not_before
        )

        not_after = validate_utc_timestamp(
            self.not_after
        )

        if not_after < not_before:

            raise CertificateMetadataError(
                "INVALID_VALIDITY_INTERVAL"
            )

        if (
            len(normalized["dns_sans"])
            + len(normalized["ip_sans"])
            > MAX_SAN_ENTRIES
        ):

            raise CertificateMetadataError(
                "SAN_LIMIT_EXCEEDED"
            )

        for field, value in normalized.items():

            object.__setattr__(
                self,
                field,
                value,
            )

    @property
    def public_key_classification(self):

        return classify_public_key(
            self.public_key_algorithm
        )

    @property
    def signature_classification(self):

        return classify_certificate_signature(
            self.signature_algorithm
        )

    def to_dict(self):

        result = asdict(self)

        result["dns_sans"] = list(
            self.dns_sans
        )

        result["ip_sans"] = list(
            self.ip_sans
        )

        result["public_key_classification"] = asdict(
            self.public_key_classification
        )

        result["signature_classification"] = asdict(
            self.signature_classification
        )

        return result


# ==========================================
# 8. Strict Metadata Parsing
# ==========================================

def parse_certificate_metadata(payload):

    if type(payload) is not dict:

        raise CertificateMetadataError(
            "INVALID_CERTIFICATE_PAYLOAD"
        )

    if set(payload) != CERTIFICATE_FIELDS:

        raise CertificateMetadataError(
            "INVALID_CERTIFICATE_SCHEMA"
        )

    return CertificateMetadata(**payload)


def parse_certificate_chain(payload):

    if type(payload) not in (list, tuple):

        raise CertificateMetadataError(
            "INVALID_CHAIN_PAYLOAD"
        )

    if not 1 <= len(payload) <= MAX_CHAIN_CERTIFICATES:

        raise CertificateMetadataError(
            "INVALID_CHAIN_LENGTH"
        )

    return tuple(
        parse_certificate_metadata(certificate)
        for certificate in payload
    )
