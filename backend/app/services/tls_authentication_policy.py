from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class TLSSignatureScheme:

    name: str
    classification: str
    certificate_key: str
    digest: str | None = None
    required_curve: str | None = None
    nist_security_category: int | None = None


def build_signature_registry():

    registry = {}

    for key_type, prefix in (
        ("RSA", "rsa_pss_rsae"),
        ("RSA-PSS", "rsa_pss_pss"),
    ):

        for digest in ("sha256", "sha384", "sha512"):

            name = f"{prefix}_{digest}"

            registry[name] = TLSSignatureScheme(
                name=name,
                classification="CLASSICAL",
                certificate_key=key_type,
                digest=digest.upper(),
            )

    for curve, digest in (
        ("secp256r1", "sha256"),
        ("secp384r1", "sha384"),
        ("secp521r1", "sha512"),
    ):

        name = f"ecdsa_{curve}_{digest}"

        registry[name] = TLSSignatureScheme(
            name=name,
            classification="CLASSICAL",
            certificate_key="EC",
            digest=digest.upper(),
            required_curve=curve,
        )

    for name in ("ed25519", "ed448"):

        registry[name] = TLSSignatureScheme(
            name=name,
            classification="CLASSICAL",
            certificate_key=name.upper(),
        )

    for variant, category in (
        (44, 2),
        (65, 3),
        (87, 5),
    ):

        name = f"mldsa{variant}"

        registry[name] = TLSSignatureScheme(
            name=name,
            classification="POST_QUANTUM",
            certificate_key=f"ML-DSA-{variant}",
            nist_security_category=category,
        )

    return MappingProxyType(registry)


TLS_SIGNATURE_SCHEMES = build_signature_registry()


SIGNATURE_ALIASES = MappingProxyType({
    "ml-dsa-44": "mldsa44",
    "ml-dsa-65": "mldsa65",
    "ml-dsa-87": "mldsa87",
})


CURVE_ALIASES = MappingProxyType({
    "prime256v1": "secp256r1",
    "secp256r1": "secp256r1",
    "p-256": "secp256r1",
    "secp384r1": "secp384r1",
    "p-384": "secp384r1",
    "secp521r1": "secp521r1",
    "p-521": "secp521r1",
})


def normalize_signature_scheme(value):

    if (
        type(value) is not str
        or not 1 <= len(value) <= 128
        or not value.isascii()
        or not all(
            char.isalnum() or char in "_-"
            for char in value
        )
    ):

        return None

    name = value.lower()

    name = SIGNATURE_ALIASES.get(name, name)

    return name if name in TLS_SIGNATURE_SCHEMES else None


def classify_tls_signature(value):

    name = normalize_signature_scheme(value)

    if name is None:
        return None

    return TLS_SIGNATURE_SCHEMES[name]


def normalize_authentication_curve(value):

    if type(value) is not str:
        return None

    return CURVE_ALIASES.get(value.lower())
