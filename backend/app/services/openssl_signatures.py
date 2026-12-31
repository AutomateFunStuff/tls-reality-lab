import re
from dataclasses import dataclass

from app.services.openssl_executor import (
    OpenSSLOperation,
    execute_openssl,
)


class OpenSSLSignatureError(ValueError):
    """Raised when signature metadata cannot be parsed."""


MAX_SIGNATURE_COUNT = 512
MAX_OUTPUT_LENGTH = 262144

SCHEME_PATTERN = re.compile(
    r"^[A-Za-z0-9_-]{1,128}$"
)

ALIAS_PATTERN = re.compile(
    r"^[A-Za-z0-9_./-]{1,128}$"
)

PROVIDER_PATTERN = re.compile(
    r"^(?P<names>\{[^{}]+\}|[A-Za-z0-9_./-]+)"
    r"\s+@\s+"
    r"(?P<provider>[A-Za-z0-9_.-]+)$"
)


# ==========================================
# 1. TLS Signature Registries
# ==========================================

RSA_PSS_SCHEMES = {
    f"rsa_pss_{key_type}_{digest}"
    for key_type in ("rsae", "pss")
    for digest in ("sha256", "sha384", "sha512")
}

RSA_PKCS1_SCHEMES = {
    f"rsa_pkcs1_{digest}"
    for digest in (
        "sha1", "sha224", "sha256",
        "sha384", "sha512",
    )
}

ECDSA_SCHEMES = {
    "ecdsa_secp256r1_sha256",
    "ecdsa_secp384r1_sha384",
    "ecdsa_secp521r1_sha512",
    "ecdsa_sha224",
    "ecdsa_sha1",
    "ecdsa_brainpoolp256r1tls13_sha256",
    "ecdsa_brainpoolp384r1tls13_sha384",
    "ecdsa_brainpoolp512r1tls13_sha512",
}

DSA_SCHEMES = {
    f"dsa_{digest}"
    for digest in (
        "sha1", "sha224", "sha256",
        "sha384", "sha512",
    )
}

ML_DSA_SCHEMES = {
    "mldsa44": ("ML-DSA-44", 2),
    "mldsa65": ("ML-DSA-65", 3),
    "mldsa87": ("ML-DSA-87", 5),
}


# ==========================================
# 2. Structured Metadata
# ==========================================

@dataclass(frozen=True, slots=True)
class TLSSignatureInfo:
    name: str
    family: str
    classification: str
    parameter_set: str | None
    hash_algorithm: str | None
    security_category: int | None
    legacy_hash: bool


@dataclass(frozen=True, slots=True)
class ProviderSignatureInfo:
    aliases: tuple[str, ...]
    provider: str


@dataclass(frozen=True, slots=True)
class OpenSSLSignatureInventory:
    tls_signatures: tuple[TLSSignatureInfo, ...]
    provider_signatures: tuple[ProviderSignatureInfo, ...]

    @property
    def total_schemes(self) -> int:
        return len(self.tls_signatures)

    @property
    def classical_schemes(self):
        return tuple(
            scheme for scheme in self.tls_signatures
            if scheme.classification == "CLASSICAL"
        )

    @property
    def pqc_schemes(self):
        return tuple(
            scheme for scheme in self.tls_signatures
            if scheme.classification == "POST_QUANTUM"
        )

    @property
    def unknown_schemes(self):
        return tuple(
            scheme for scheme in self.tls_signatures
            if scheme.classification == "UNKNOWN"
        )

    @property
    def family_counts(self) -> dict[str, int]:
        counts = {}

        for scheme in self.tls_signatures:
            family = scheme.family
            counts[family] = counts.get(family, 0) + 1

        return counts

    def has_tls_signature(self, name: str) -> bool:
        return any(
            scheme.name.lower() == name.lower()
            for scheme in self.tls_signatures
        )

    def has_provider_signature(self, name: str) -> bool:
        return any(
            alias.lower() == name.lower()
            for entry in self.provider_signatures
            for alias in entry.aliases
        )


# ==========================================
# 3. TLS Signature Classification
# ==========================================

def classify_tls_signature(
    name: str,
) -> TLSSignatureInfo:

    if (
        not isinstance(name, str)
        or not SCHEME_PATTERN.fullmatch(name)
    ):
        raise OpenSSLSignatureError(
            "Invalid TLS signature scheme name."
        )

    normalized = name.lower()

    family = "UNKNOWN"
    classification = "UNKNOWN"
    parameter_set = None
    hash_algorithm = None
    security_category = None

    if normalized in ML_DSA_SCHEMES:

        family = "ML_DSA"
        classification = "POST_QUANTUM"

        parameter_set, security_category = (
            ML_DSA_SCHEMES[normalized]
        )

    elif normalized in RSA_PSS_SCHEMES:

        family = "RSA"
        classification = "CLASSICAL"

        parameter_set = (
            "RSA_PSS_RSAE"
            if "_rsae_" in normalized
            else "RSA_PSS_PSS"
        )

    elif normalized in RSA_PKCS1_SCHEMES:

        family = "RSA"
        classification = "CLASSICAL"
        parameter_set = "RSA_PKCS1_V1_5"

    elif normalized in ECDSA_SCHEMES:

        family = "ECDSA"
        classification = "CLASSICAL"

        parts = normalized.split("_")

        if len(parts) == 3:
            parameter_set = parts[1]

    elif normalized in DSA_SCHEMES:

        family = "DSA"
        classification = "CLASSICAL"

    elif normalized in ("ed25519", "ed448"):

        family = "EDDSA"
        classification = "CLASSICAL"
        parameter_set = normalized

    if family in ("RSA", "ECDSA", "DSA"):

        digest = normalized.rsplit("_", 1)[-1]

        if digest in (
            "sha1", "sha224", "sha256",
            "sha384", "sha512",
        ):
            hash_algorithm = digest.upper()

    return TLSSignatureInfo(
        name=name,
        family=family,
        classification=classification,
        parameter_set=parameter_set,
        hash_algorithm=hash_algorithm,
        security_category=security_category,
        legacy_hash=(hash_algorithm == "SHA1"),
    )


# ==========================================
# 4. TLS Signature Output Parser
# ==========================================

def parse_tls_signatures(
    output: str,
) -> tuple[TLSSignatureInfo, ...]:

    if not isinstance(output, str) or not output.strip():
        raise OpenSSLSignatureError(
            "No TLS signature metadata available."
        )

    if len(output) > MAX_OUTPUT_LENGTH:
        raise OpenSSLSignatureError(
            "TLS signature output exceeds allowed size."
        )

    names = output.strip().split(":")

    if len(names) > MAX_SIGNATURE_COUNT:
        raise OpenSSLSignatureError(
            "Too many TLS signature schemes."
        )

    schemes = {}

    for name in names:

        scheme = classify_tls_signature(
            name.strip()
        )

        schemes.setdefault(
            scheme.name.lower(),
            scheme,
        )

    return tuple(schemes.values())


# ==========================================
# 5. Provider Signature Output Parser
# ==========================================

def parse_provider_signatures(
    output: str,
) -> tuple[ProviderSignatureInfo, ...]:

    if not isinstance(output, str) or not output.strip():
        raise OpenSSLSignatureError(
            "No provider signature metadata available."
        )

    if len(output) > MAX_OUTPUT_LENGTH:
        raise OpenSSLSignatureError(
            "Provider output exceeds allowed size."
        )

    lines = [
        line.strip()
        for line in output.splitlines()
        if line.strip()
    ]

    if len(lines) > MAX_SIGNATURE_COUNT:
        raise OpenSSLSignatureError(
            "Too many provider signature entries."
        )

    entries = []

    for line in lines:

        match = PROVIDER_PATTERN.fullmatch(line)

        if match is None:
            raise OpenSSLSignatureError(
                "Unsupported provider signature format."
            )

        names = match.group("names")

        if names.startswith("{"):
            aliases = tuple(
                alias.strip()
                for alias in names[1:-1].split(",")
            )
        else:
            aliases = (names,)

        if not aliases or len(aliases) > 64:
            raise OpenSSLSignatureError(
                "Invalid provider alias count."
            )

        if not all(
            ALIAS_PATTERN.fullmatch(alias)
            for alias in aliases
        ):
            raise OpenSSLSignatureError(
                "Invalid provider signature alias."
            )

        entry = ProviderSignatureInfo(
            aliases=tuple(dict.fromkeys(aliases)),
            provider=match.group("provider"),
        )

        if entry not in entries:
            entries.append(entry)

    return tuple(entries)


# ==========================================
# 6. Local Capability Discovery
# ==========================================

def detect_openssl_signatures(
    *,
    binary: str | None = None,
) -> OpenSSLSignatureInventory:

    tls_result = execute_openssl(
        OpenSSLOperation.TLS_SIGNATURE_ALGORITHMS,
        binary=binary,
    )

    tls_signatures = parse_tls_signatures(
        tls_result.output
    )

    provider_result = execute_openssl(
        OpenSSLOperation.SIGNATURE_ALGORITHMS,
        binary=binary,
    )

    provider_signatures = parse_provider_signatures(
        provider_result.output
    )

    return OpenSSLSignatureInventory(
        tls_signatures=tls_signatures,
        provider_signatures=provider_signatures,
    )
