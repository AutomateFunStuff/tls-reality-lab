from dataclasses import dataclass, asdict
from typing import Callable, TypeVar, Generic

from app.services.openssl_executor import (
    OpenSSLOperation,
    OpenSSLExecutionError,
    execute_openssl,
)

from app.services.openssl_version import (
    OpenSSLVersionInfo,
    OpenSSLVersionError,
    parse_openssl_version,
)

from app.services.openssl_ciphers import (
    OpenSSLCipherInventory,
    OpenSSLCipherError,
    parse_openssl_ciphers,
)

from app.services.openssl_groups import (
    TLSGroupInfo,
    ProviderKEMInfo,
    OpenSSLGroupError,
    parse_tls_groups,
    parse_provider_kems,
)

from app.services.openssl_signatures import (
    TLSSignatureInfo,
    ProviderSignatureInfo,
    OpenSSLSignatureError,
    parse_tls_signatures,
    parse_provider_signatures,
)


T = TypeVar("T")


PARSER_ERRORS = (
    OpenSSLVersionError,
    OpenSSLCipherError,
    OpenSSLGroupError,
    OpenSSLSignatureError,
)


# ==========================================
# 1. Discovery Result
# ==========================================

@dataclass(frozen=True, slots=True)
class DiscoveryResult(Generic[T]):

    status: str

    data: T | None

    error_code: str | None = None

    @property
    def available(self) -> bool:

        return (
            self.status == "AVAILABLE"
            and self.data is not None
        )


# ==========================================
# 2. PQC Capability Indicators
# ==========================================

@dataclass(frozen=True, slots=True)
class PQCCapabilityIndicators:

    hybrid_tls_groups: bool | None

    standalone_pqc_tls_groups: bool | None

    ml_kem_provider: bool | None

    pqc_tls_signatures: bool | None

    ml_dsa_provider: bool | None

    slh_dsa_provider: bool | None


# ==========================================
# 3. Unified Capability Report
# ==========================================

@dataclass(frozen=True, slots=True)
class OpenSSLCapabilityReport:

    version: DiscoveryResult[OpenSSLVersionInfo]

    ciphers: DiscoveryResult[OpenSSLCipherInventory]

    tls_groups: DiscoveryResult[
        tuple[TLSGroupInfo, ...]
    ]

    provider_kems: DiscoveryResult[
        tuple[ProviderKEMInfo, ...]
    ]

    tls_signatures: DiscoveryResult[
        tuple[TLSSignatureInfo, ...]
    ]

    provider_signatures: DiscoveryResult[
        tuple[ProviderSignatureInfo, ...]
    ]

    pqc: PQCCapabilityIndicators

    source: str = "LOCAL_OPENSSL"

    @property
    def sections(self) -> tuple[DiscoveryResult, ...]:

        return (
            self.version,
            self.ciphers,
            self.tls_groups,
            self.provider_kems,
            self.tls_signatures,
            self.provider_signatures,
        )

    @property
    def successful_sections(self) -> int:

        return sum(
            section.available
            for section in self.sections
        )

    @property
    def failed_sections(self) -> int:

        return len(self.sections) - (
            self.successful_sections
        )

    @property
    def status(self) -> str:

        if self.successful_sections == len(self.sections):

            return "COMPLETE"

        if self.successful_sections == 0:

            return "UNAVAILABLE"

        return "PARTIAL"

    @property
    def cipher_count(self) -> int | None:

        if not self.ciphers.available:

            return None

        return self.ciphers.data.total

    @property
    def tls13_cipher_count(self) -> int | None:

        if not self.ciphers.available:

            return None

        return len(
            self.ciphers.data.tls13_ciphers
        )

    @property
    def tls_group_count(self) -> int | None:

        if not self.tls_groups.available:

            return None

        return len(self.tls_groups.data)

    @property
    def tls_signature_count(self) -> int | None:

        if not self.tls_signatures.available:

            return None

        return len(self.tls_signatures.data)

    def to_dict(self) -> dict:

        result = asdict(self)

        result["status"] = self.status

        result["summary"] = {
            "successful_sections": self.successful_sections,
            "failed_sections": self.failed_sections,
            "cipher_count": self.cipher_count,
            "tls13_cipher_count": self.tls13_cipher_count,
            "tls_group_count": self.tls_group_count,
            "tls_signature_count": self.tls_signature_count,
        }

        result["limitations"] = [
            "Local OpenSSL capability discovery only.",
            "Listed algorithms are not verified negotiations.",
            "Provider availability does not imply TLS support.",
            "No remote endpoint has been assessed.",
            "Unknown capability does not mean unsupported.",
        ]

        return result


# ==========================================
# 4. Independent Discovery
# ==========================================

def discover_section(
    operation: OpenSSLOperation,
    parser: Callable[[str], T],
    *,
    binary: str | None = None,
) -> DiscoveryResult[T]:

    try:

        result = execute_openssl(
            operation,
            binary=binary,
        )

    except OpenSSLExecutionError:

        return DiscoveryResult(
            status="UNAVAILABLE",
            data=None,
            error_code="EXECUTION_FAILED",
        )

    try:

        parsed = parser(result.output)

    except PARSER_ERRORS:

        return DiscoveryResult(
            status="UNAVAILABLE",
            data=None,
            error_code="PARSING_FAILED",
        )

    return DiscoveryResult(
        status="AVAILABLE",
        data=parsed,
    )


# ==========================================
# 5. Capability Classification
# ==========================================

def has_classification(
    result: DiscoveryResult,
    classification: str,
) -> bool | None:

    if not result.available:

        return None

    return any(
        entry.classification == classification
        for entry in result.data
    )


ML_KEM_ALIASES = frozenset({
    "ml-kem-512",
    "ml-kem-768",
    "ml-kem-1024",
    "mlkem512",
    "mlkem768",
    "mlkem1024",
})


ML_DSA_ALIASES = frozenset({
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "mldsa44",
    "mldsa65",
    "mldsa87",
})


SLH_DSA_ALIASES = frozenset(
    f"slh-dsa-{hash_family}-{size}{variant}"
    for hash_family in ("sha2", "shake")
    for size in (128, 192, 256)
    for variant in ("s", "f")
)


def has_provider_algorithm(
    result: DiscoveryResult,
    aliases: frozenset[str],
) -> bool | None:

    if not result.available:

        return None

    return any(
        alias.lower() in aliases
        for entry in result.data
        for alias in entry.aliases
    )


def build_pqc_indicators(
    tls_groups: DiscoveryResult,
    provider_kems: DiscoveryResult,
    tls_signatures: DiscoveryResult,
    provider_signatures: DiscoveryResult,
) -> PQCCapabilityIndicators:

    return PQCCapabilityIndicators(

        hybrid_tls_groups=has_classification(
            tls_groups,
            "HYBRID",
        ),

        standalone_pqc_tls_groups=has_classification(
            tls_groups,
            "POST_QUANTUM",
        ),

        ml_kem_provider=has_provider_algorithm(
            provider_kems,
            ML_KEM_ALIASES,
        ),

        pqc_tls_signatures=has_classification(
            tls_signatures,
            "POST_QUANTUM",
        ),

        ml_dsa_provider=has_provider_algorithm(
            provider_signatures,
            ML_DSA_ALIASES,
        ),

        slh_dsa_provider=has_provider_algorithm(
            provider_signatures,
            SLH_DSA_ALIASES,
        ),

    )


# ==========================================
# 6. Unified Capability Discovery
# ==========================================

def discover_openssl_capabilities(
    *,
    binary: str | None = None,
) -> OpenSSLCapabilityReport:

    version = discover_section(
        OpenSSLOperation.VERSION,
        parse_openssl_version,
        binary=binary,
    )

    ciphers = discover_section(
        OpenSSLOperation.TLS_CIPHERS,
        parse_openssl_ciphers,
        binary=binary,
    )

    tls_groups = discover_section(
        OpenSSLOperation.TLS_GROUPS,
        parse_tls_groups,
        binary=binary,
    )

    provider_kems = discover_section(
        OpenSSLOperation.KEM_ALGORITHMS,
        parse_provider_kems,
        binary=binary,
    )

    tls_signatures = discover_section(
        OpenSSLOperation.TLS_SIGNATURE_ALGORITHMS,
        parse_tls_signatures,
        binary=binary,
    )

    provider_signatures = discover_section(
        OpenSSLOperation.SIGNATURE_ALGORITHMS,
        parse_provider_signatures,
        binary=binary,
    )

    pqc = build_pqc_indicators(
        tls_groups,
        provider_kems,
        tls_signatures,
        provider_signatures,
    )

    return OpenSSLCapabilityReport(
        version=version,
        ciphers=ciphers,
        tls_groups=tls_groups,
        provider_kems=provider_kems,
        tls_signatures=tls_signatures,
        provider_signatures=provider_signatures,
        pqc=pqc,
    )
