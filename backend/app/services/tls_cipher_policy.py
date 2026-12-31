from dataclasses import dataclass

from app.services.openssl_ciphers import (
    OpenSSLCipherInventory,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
)


MAX_CIPHER_CANDIDATES = 12


class CipherPolicyError(ValueError):
    pass


# ==========================================
# 1. Approved Cipher Definition
# ==========================================

@dataclass(frozen=True, slots=True)
class ApprovedCipher:

    name: str

    protocol: TLSProtocol

    security_profile: str


# ==========================================
# 2. Approved TLS 1.3 Cipher Suites
# ==========================================

TLS13_CIPHERS = (
    ApprovedCipher(
        "TLS_AES_256_GCM_SHA384",
        TLSProtocol.TLS13,
        "MODERN_AEAD",
    ),
    ApprovedCipher(
        "TLS_AES_128_GCM_SHA256",
        TLSProtocol.TLS13,
        "MODERN_AEAD",
    ),
    ApprovedCipher(
        "TLS_CHACHA20_POLY1305_SHA256",
        TLSProtocol.TLS13,
        "MODERN_AEAD",
    ),
)


# ==========================================
# 3. Approved TLS 1.2 Cipher Suites
# ==========================================

TLS12_CIPHERS = (
    ApprovedCipher(
        "ECDHE-RSA-AES256-GCM-SHA384",
        TLSProtocol.TLS12,
        "EPHEMERAL_AEAD",
    ),
    ApprovedCipher(
        "ECDHE-RSA-AES128-GCM-SHA256",
        TLSProtocol.TLS12,
        "EPHEMERAL_AEAD",
    ),
    ApprovedCipher(
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        TLSProtocol.TLS12,
        "EPHEMERAL_AEAD",
    ),
    ApprovedCipher(
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        TLSProtocol.TLS12,
        "EPHEMERAL_AEAD",
    ),
    ApprovedCipher(
        "ECDHE-RSA-CHACHA20-POLY1305",
        TLSProtocol.TLS12,
        "EPHEMERAL_AEAD",
    ),
    ApprovedCipher(
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        TLSProtocol.TLS12,
        "EPHEMERAL_AEAD",
    ),
    ApprovedCipher(
        "DHE-RSA-AES256-GCM-SHA384",
        TLSProtocol.TLS12,
        "EPHEMERAL_AEAD",
    ),
    ApprovedCipher(
        "DHE-RSA-AES128-GCM-SHA256",
        TLSProtocol.TLS12,
        "EPHEMERAL_AEAD",
    ),
    ApprovedCipher(
        "AES256-GCM-SHA384",
        TLSProtocol.TLS12,
        "LEGACY_STATIC_RSA",
    ),
)


APPROVED_CIPHERS = (
    TLS13_CIPHERS + TLS12_CIPHERS
)


# ==========================================
# 4. Validate Individual Cipher
# ==========================================

def validate_cipher(
    name: str,
    protocol: TLSProtocol,
) -> ApprovedCipher:

    if not isinstance(protocol, TLSProtocol):

        raise CipherPolicyError(
            "Invalid TLS protocol."
        )

    if not isinstance(name, str):

        raise CipherPolicyError(
            "Invalid cipher name."
        )

    if not name or len(name) > 128:

        raise CipherPolicyError(
            "Invalid cipher name."
        )

    for cipher in APPROVED_CIPHERS:

        if (
            cipher.name == name
            and cipher.protocol is protocol
        ):

            return cipher

    raise CipherPolicyError(
        "Cipher is not approved for this protocol."
    )


# ==========================================
# 5. Build Restricted OpenSSL Arguments
# ==========================================

def build_cipher_arguments(
    name: str,
    protocol: TLSProtocol,
) -> tuple[str, ...]:

    cipher = validate_cipher(
        name,
        protocol,
    )

    option = (
        "-ciphersuites"
        if protocol is TLSProtocol.TLS13
        else "-cipher"
    )

    return (
        option,
        cipher.name,
    )


# ==========================================
# 6. Select Locally Available Candidates
# ==========================================

def select_cipher_candidates(
    inventory: OpenSSLCipherInventory,
    *,
    protocol: TLSProtocol | None = None,
    max_candidates: int = MAX_CIPHER_CANDIDATES,
    include_legacy: bool = True,
) -> tuple[ApprovedCipher, ...]:

    if not isinstance(
        inventory,
        OpenSSLCipherInventory,
    ):

        raise CipherPolicyError(
            "Invalid cipher inventory."
        )

    if (
        protocol is not None
        and not isinstance(protocol, TLSProtocol)
    ):

        raise CipherPolicyError(
            "Invalid TLS protocol."
        )

    if (
        type(max_candidates) is not int
        or not 1 <= max_candidates <= MAX_CIPHER_CANDIDATES
    ):

        raise CipherPolicyError(
            "Invalid cipher candidate limit."
        )

    if type(include_legacy) is not bool:

        raise CipherPolicyError(
            "Invalid legacy cipher policy."
        )

    available = {
        (cipher.name, cipher.protocol_label)
        for cipher in inventory.ciphers
    }

    selected = []

    for cipher in APPROVED_CIPHERS:

        if (
            protocol is not None
            and cipher.protocol is not protocol
        ):

            continue

        if (
            not include_legacy
            and cipher.security_profile == "LEGACY_STATIC_RSA"
        ):

            continue

        if (
            cipher.name,
            cipher.protocol.value,
        ) not in available:

            continue

        selected.append(cipher)

        if len(selected) >= max_candidates:

            break

    return tuple(selected)
