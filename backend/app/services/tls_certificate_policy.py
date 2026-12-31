from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType


# ==========================================
# 1. Algorithm Classification
# ==========================================

class CertificateAlgorithmClass(str, Enum):

    CLASSICAL = "CLASSICAL"

    POST_QUANTUM = "POST_QUANTUM"

    UNKNOWN = "UNKNOWN"


class CertificateAlgorithmRole(str, Enum):

    PUBLIC_KEY = "PUBLIC_KEY"

    CERTIFICATE_SIGNATURE = "CERTIFICATE_SIGNATURE"


@dataclass(frozen=True, slots=True)
class CertificateAlgorithm:

    name: str

    classification: CertificateAlgorithmClass

    family: str

    role: CertificateAlgorithmRole

    digest: str | None = None

    nist_security_category: int | None = None

    legacy: bool = False


CLASSICAL = CertificateAlgorithmClass.CLASSICAL

POST_QUANTUM = (
    CertificateAlgorithmClass.POST_QUANTUM
)

UNKNOWN = CertificateAlgorithmClass.UNKNOWN

PUBLIC_KEY = CertificateAlgorithmRole.PUBLIC_KEY

SIGNATURE = (
    CertificateAlgorithmRole.CERTIFICATE_SIGNATURE
)


# ==========================================
# 2. Restricted Identifier Normalization
# ==========================================

def normalize_algorithm_identifier(value):

    if not isinstance(value, str):

        return None

    if not value or len(value) > 128:

        return None

    if not value.isascii():

        return None

    if not all(
        character.isalnum()
        or character in "._-+/"
        for character in value
    ):

        return None

    return value.lower()


# ==========================================
# 3. Registry Construction
# ==========================================

def register_algorithm(
    registry,
    algorithm,
    aliases=(),
):

    for name in (algorithm.name, *aliases):

        normalized = (
            normalize_algorithm_identifier(name)
        )

        if normalized is None:

            raise ValueError(
                "INVALID_ALGORITHM_REGISTRY_ENTRY"
            )

        existing = registry.get(normalized)

        if (
            existing is not None
            and existing != algorithm
        ):

            raise ValueError(
                "CONFLICTING_ALGORITHM_ALIAS"
            )

        registry[normalized] = algorithm


def build_public_key_registry():

    registry = {}

    entries = (
        (
            "RSA",
            "RSA",
            False,
            (
                "rsaEncryption",
                "1.2.840.113549.1.1.1",
            ),
        ),
        (
            "RSA-PSS",
            "RSA",
            False,
            (
                "RSASSA-PSS",
                "rsassaPss",
                "1.2.840.113549.1.1.10",
            ),
        ),
        (
            "EC",
            "EC",
            False,
            (
                "id-ecPublicKey",
                "1.2.840.10045.2.1",
            ),
        ),
        (
            "ED25519",
            "EDDSA",
            False,
            ("1.3.101.112",),
        ),
        (
            "ED448",
            "EDDSA",
            False,
            ("1.3.101.113",),
        ),
        (
            "DSA",
            "DSA",
            True,
            (
                "dsaEncryption",
                "1.2.840.10040.4.1",
            ),
        ),
    )

    for name, family, legacy, aliases in entries:

        register_algorithm(
            registry,
            CertificateAlgorithm(
                name=name,
                classification=CLASSICAL,
                family=family,
                role=PUBLIC_KEY,
                legacy=legacy,
            ),
            aliases,
        )

    return registry


def build_signature_registry():

    registry = {}

    # RSA PKCS#1 v1.5 signatures.

    rsa_entries = (
        ("MD5", "4", True),
        ("SHA1", "5", True),
        ("SHA224", "14", False),
        ("SHA256", "11", False),
        ("SHA384", "12", False),
        ("SHA512", "13", False),
    )

    for digest, oid_suffix, legacy in rsa_entries:

        aliases = (
            f"{digest}WithRSAEncryption",
            f"1.2.840.113549.1.1.{oid_suffix}",
        )

        if digest.startswith("SHA"):

            suffix = digest[3:]

            provider_alias = (
                f"RSA-SHA-{suffix}"
                if digest == "SHA1"
                else f"RSA-SHA2-{suffix}"
            )

            aliases += (provider_alias,)

        register_algorithm(
            registry,
            CertificateAlgorithm(
                name=f"RSA-{digest}",
                classification=CLASSICAL,
                family="RSA_PKCS1",
                role=SIGNATURE,
                digest=digest,
                legacy=legacy,
            ),
            aliases,
        )

    # RSA-PSS digest depends on its parameters.
    # Do not infer SHA256 or another digest.

    register_algorithm(
        registry,
        CertificateAlgorithm(
            name="RSA-PSS",
            classification=CLASSICAL,
            family="RSA_PSS",
            role=SIGNATURE,
        ),
        (
            "RSASSA-PSS",
            "rsassaPss",
            "1.2.840.113549.1.1.10",
        ),
    )

    # ECDSA certificate signatures.

    ecdsa_entries = (
        ("SHA1", "1.2.840.10045.4.1", True),
        ("SHA224", "1.2.840.10045.4.3.1", False),
        ("SHA256", "1.2.840.10045.4.3.2", False),
        ("SHA384", "1.2.840.10045.4.3.3", False),
        ("SHA512", "1.2.840.10045.4.3.4", False),
    )

    for digest, oid, legacy in ecdsa_entries:

        provider_alias = (
            "ECDSA-SHA-1"
            if digest == "SHA1"
            else f"ECDSA-SHA2-{digest[3:]}"
        )

        register_algorithm(
            registry,
            CertificateAlgorithm(
                name=f"ECDSA-{digest}",
                classification=CLASSICAL,
                family="ECDSA",
                role=SIGNATURE,
                digest=digest,
                legacy=legacy,
            ),
            (
                f"ecdsa-with-{digest}",
                provider_alias,
                oid,
            ),
        )

    # EdDSA uses algorithm-defined hashing.
    # No separate digest is inferred.

    for name, oid in (
        ("ED25519", "1.3.101.112"),
        ("ED448", "1.3.101.113"),
    ):

        register_algorithm(
            registry,
            CertificateAlgorithm(
                name=name,
                classification=CLASSICAL,
                family="EDDSA",
                role=SIGNATURE,
            ),
            (oid,),
        )

    for digest, oid in (
        ("SHA1", "1.2.840.10040.4.3"),
        ("SHA224", "2.16.840.1.101.3.4.3.1"),
        ("SHA256", "2.16.840.1.101.3.4.3.2"),
    ):

        register_algorithm(
            registry,
            CertificateAlgorithm(
                name=f"DSA-{digest}",
                classification=CLASSICAL,
                family="DSA",
                role=SIGNATURE,
                digest=digest,
                legacy=True,
            ),
            (
                f"dsa_with_{digest}",
                oid,
            ),
        )

    return registry


# ==========================================
# 4. Post-Quantum Signature Registry
# ==========================================

def register_pqc_algorithms(
    registry,
    role,
):

    # FIPS 204: ML-DSA.

    for parameter, category, oid_suffix in (
        (44, 2, 17),
        (65, 3, 18),
        (87, 5, 19),
    ):

        name = f"ML-DSA-{parameter}"

        register_algorithm(
            registry,
            CertificateAlgorithm(
                name=name,
                classification=POST_QUANTUM,
                family="ML_DSA",
                role=role,
                nist_security_category=category,
            ),
            (
                f"MLDSA{parameter}",
                f"id-ml-dsa-{parameter}",
                f"2.16.840.1.101.3.4.3.{oid_suffix}",
            ),
        )

    # FIPS 205: Pure SLH-DSA variants.
    # SHA2 and SHAKE families, small and fast.

    oid_suffix = 20

    for hash_family in ("SHA2", "SHAKE"):

        for parameter, category in (
            (128, 1),
            (192, 3),
            (256, 5),
        ):

            for variant in ("s", "f"):

                name = (
                    f"SLH-DSA-{hash_family}-"
                    f"{parameter}{variant}"
                )

                register_algorithm(
                    registry,
                    CertificateAlgorithm(
                        name=name,
                        classification=POST_QUANTUM,
                        family="SLH_DSA",
                        role=role,
                        nist_security_category=category,
                    ),
                    (
                        f"id-{name.lower()}",
                        (
                            "2.16.840.1.101.3.4.3."
                            f"{oid_suffix}"
                        ),
                    ),
                )

                oid_suffix += 1


# ==========================================
# 5. Immutable Algorithm Registries
# ==========================================

def build_registry(role):

    if role is PUBLIC_KEY:

        registry = build_public_key_registry()

    elif role is SIGNATURE:

        registry = build_signature_registry()

    else:

        raise ValueError(
            "INVALID_CERTIFICATE_ALGORITHM_ROLE"
        )

    register_pqc_algorithms(
        registry,
        role,
    )

    return MappingProxyType(registry)


PUBLIC_KEY_ALGORITHMS = build_registry(
    PUBLIC_KEY
)

CERTIFICATE_SIGNATURE_ALGORITHMS = (
    build_registry(SIGNATURE)
)


# ==========================================
# 6. Safe Classification Interface
# ==========================================

def unknown_algorithm(role):

    return CertificateAlgorithm(
        name="UNKNOWN",
        classification=UNKNOWN,
        family="UNKNOWN",
        role=role,
    )


def classify_public_key(value):

    normalized = (
        normalize_algorithm_identifier(value)
    )

    if normalized is None:

        return unknown_algorithm(PUBLIC_KEY)

    return PUBLIC_KEY_ALGORITHMS.get(
        normalized,
        unknown_algorithm(PUBLIC_KEY),
    )


def classify_certificate_signature(value):

    normalized = (
        normalize_algorithm_identifier(value)
    )

    if normalized is None:

        return unknown_algorithm(SIGNATURE)

    return CERTIFICATE_SIGNATURE_ALGORITHMS.get(
        normalized,
        unknown_algorithm(SIGNATURE),
    )
