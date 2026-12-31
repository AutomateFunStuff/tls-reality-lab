import re

from dataclasses import dataclass

from app.services.openssl_executor import (
    OpenSSLOperation,
    execute_openssl,
)


class OpenSSLGroupError(ValueError):
    """Raised when group metadata cannot be parsed."""


MAX_GROUP_COUNT = 256

MAX_OUTPUT_LENGTH = 262144

GROUP_NAME_PATTERN = re.compile(
    r"^[A-Za-z0-9_-]{1,128}$"
)

PROVIDER_PATTERN = re.compile(
    r"^(?P<names>\{[^{}]+\}|[A-Za-z0-9_.-]+)"
    r"\s+@\s+"
    r"(?P<provider>[A-Za-z0-9_.-]+)$"
)

ALIAS_PATTERN = re.compile(
    r"^[A-Za-z0-9_.-]{1,128}$"
)


# ==========================================
# 1. Known TLS Group Registries
# ==========================================

CLASSICAL_GROUPS = {
    "secp256r1": "ECDHE",
    "secp384r1": "ECDHE",
    "secp521r1": "ECDHE",
    "x25519": "ECDHE",
    "x448": "ECDHE",
    "brainpoolp256r1tls13": "ECDHE",
    "brainpoolp384r1tls13": "ECDHE",
    "brainpoolp512r1tls13": "ECDHE",
    "ffdhe2048": "FFDHE",
    "ffdhe3072": "FFDHE",
    "ffdhe4096": "FFDHE",
    "ffdhe6144": "FFDHE",
    "ffdhe8192": "FFDHE",
}


PQC_GROUPS = {
    "mlkem512": ("ML-KEM-512", 1),
    "mlkem768": ("ML-KEM-768", 3),
    "mlkem1024": ("ML-KEM-1024", 5),
}


HYBRID_GROUPS = {
    "x25519mlkem768": (
        "X25519",
        "ML-KEM-768",
        3,
    ),
    "secp256r1mlkem768": (
        "secp256r1",
        "ML-KEM-768",
        3,
    ),
    "secp384r1mlkem1024": (
        "secp384r1",
        "ML-KEM-1024",
        5,
    ),
}


# ==========================================
# 2. Structured Metadata
# ==========================================

@dataclass(frozen=True, slots=True)
class TLSGroupInfo:

    name: str

    classification: str

    family: str

    classical_component: str | None

    pqc_component: str | None

    kem_security_category: int | None


@dataclass(frozen=True, slots=True)
class ProviderKEMInfo:

    aliases: tuple[str, ...]

    provider: str


@dataclass(frozen=True, slots=True)
class OpenSSLGroupInventory:

    tls_groups: tuple[TLSGroupInfo, ...]

    provider_kems: tuple[ProviderKEMInfo, ...]

    @property
    def total_groups(self) -> int:

        return len(self.tls_groups)

    @property
    def classical_groups(self) -> tuple[TLSGroupInfo, ...]:

        return tuple(
            group for group in self.tls_groups
            if group.classification == "CLASSICAL"
        )

    @property
    def hybrid_groups(self) -> tuple[TLSGroupInfo, ...]:

        return tuple(
            group for group in self.tls_groups
            if group.classification == "HYBRID"
        )

    @property
    def pqc_groups(self) -> tuple[TLSGroupInfo, ...]:

        return tuple(
            group for group in self.tls_groups
            if group.classification == "POST_QUANTUM"
        )

    @property
    def unknown_groups(self) -> tuple[TLSGroupInfo, ...]:

        return tuple(
            group for group in self.tls_groups
            if group.classification == "UNKNOWN"
        )

    def has_tls_group(self, name: str) -> bool:

        return any(
            group.name.lower() == name.lower()
            for group in self.tls_groups
        )

    def has_provider_kem(self, name: str) -> bool:

        return any(
            alias.lower() == name.lower()
            for entry in self.provider_kems
            for alias in entry.aliases
        )


# ==========================================
# 3. TLS Group Classification
# ==========================================

def classify_tls_group(name: str) -> TLSGroupInfo:

    if (
        not isinstance(name, str)
        or not GROUP_NAME_PATTERN.fullmatch(name)
    ):

        raise OpenSSLGroupError(
            "Invalid TLS group name."
        )

    normalized = name.lower()

    if normalized in CLASSICAL_GROUPS:

        return TLSGroupInfo(
            name=name,
            classification="CLASSICAL",
            family=CLASSICAL_GROUPS[normalized],
            classical_component=name,
            pqc_component=None,
            kem_security_category=None,
        )

    if normalized in PQC_GROUPS:

        component, category = PQC_GROUPS[normalized]

        return TLSGroupInfo(
            name=name,
            classification="POST_QUANTUM",
            family="ML_KEM",
            classical_component=None,
            pqc_component=component,
            kem_security_category=category,
        )

    if normalized in HYBRID_GROUPS:

        classical, pqc, category = (
            HYBRID_GROUPS[normalized]
        )

        return TLSGroupInfo(
            name=name,
            classification="HYBRID",
            family="ECDHE_ML_KEM",
            classical_component=classical,
            pqc_component=pqc,
            kem_security_category=category,
        )

    return TLSGroupInfo(
        name=name,
        classification="UNKNOWN",
        family="UNKNOWN",
        classical_component=None,
        pqc_component=None,
        kem_security_category=None,
    )


# ==========================================
# 4. TLS Group Output Parser
# ==========================================

def parse_tls_groups(
    output: str,
) -> tuple[TLSGroupInfo, ...]:

    if not isinstance(output, str) or not output.strip():

        raise OpenSSLGroupError(
            "No TLS group metadata available."
        )

    if len(output) > MAX_OUTPUT_LENGTH:

        raise OpenSSLGroupError(
            "TLS group output exceeds allowed size."
        )

    names = output.strip().split(":")

    if len(names) > MAX_GROUP_COUNT:

        raise OpenSSLGroupError(
            "Too many TLS groups."
        )

    groups: dict[str, TLSGroupInfo] = {}

    for name in names:

        group = classify_tls_group(name.strip())

        groups.setdefault(
            group.name.lower(),
            group,
        )

    return tuple(groups.values())


# ==========================================
# 5. Provider KEM Output Parser
# ==========================================

def parse_provider_kems(
    output: str,
) -> tuple[ProviderKEMInfo, ...]:

    if not isinstance(output, str) or not output.strip():

        raise OpenSSLGroupError(
            "No provider KEM metadata available."
        )

    if len(output) > MAX_OUTPUT_LENGTH:

        raise OpenSSLGroupError(
            "Provider output exceeds allowed size."
        )

    lines = [
        line.strip()
        for line in output.splitlines()
        if line.strip()
    ]

    if len(lines) > MAX_GROUP_COUNT:

        raise OpenSSLGroupError(
            "Too many provider KEM entries."
        )

    entries = []

    for line in lines:

        match = PROVIDER_PATTERN.fullmatch(line)

        if match is None:

            raise OpenSSLGroupError(
                "Unsupported provider KEM format."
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

            raise OpenSSLGroupError(
                "Invalid provider alias count."
            )

        if not all(
            ALIAS_PATTERN.fullmatch(alias)
            for alias in aliases
        ):

            raise OpenSSLGroupError(
                "Invalid provider KEM alias."
            )

        entry = ProviderKEMInfo(
            aliases=tuple(dict.fromkeys(aliases)),
            provider=match.group("provider"),
        )

        if entry not in entries:

            entries.append(entry)

    return tuple(entries)


# ==========================================
# 6. Local Capability Discovery
# ==========================================

def detect_openssl_groups(
    *,
    binary: str | None = None,
) -> OpenSSLGroupInventory:

    group_result = execute_openssl(
        OpenSSLOperation.TLS_GROUPS,
        binary=binary,
    )

    groups = parse_tls_groups(
        group_result.output
    )

    kem_result = execute_openssl(
        OpenSSLOperation.KEM_ALGORITHMS,
        binary=binary,
    )

    provider_kems = parse_provider_kems(
        kem_result.output
    )

    return OpenSSLGroupInventory(
        tls_groups=groups,
        provider_kems=provider_kems,
    )
