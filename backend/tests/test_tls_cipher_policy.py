import pytest

from app.services.openssl_ciphers import (
    OpenSSLCipherInventory,
    parse_openssl_ciphers,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
)

from app.services.tls_cipher_policy import (
    APPROVED_CIPHERS,
    TLS12_CIPHERS,
    TLS13_CIPHERS,
    CipherPolicyError,
    validate_cipher,
    build_cipher_arguments,
    select_cipher_candidates,
)


# ==========================================
# Test Inventory
# ==========================================

@pytest.fixture
def inventory():

    lines = []

    for cipher in APPROVED_CIPHERS:

        if cipher.protocol is TLSProtocol.TLS13:

            line = (
                f"{cipher.name} TLSv1.3 "
                "Kx=any Au=any "
                "Enc=AESGCM(256) Mac=AEAD"
            )

        else:

            line = (
                f"{cipher.name} TLSv1.2 "
                "Kx=ECDH Au=RSA "
                "Enc=AESGCM(256) Mac=AEAD"
            )

        lines.append(line)

    return parse_openssl_ciphers(
        "\n".join(lines)
    )


# ==========================================
# 1. Approved Registry
# 12 tests
# ==========================================

@pytest.mark.parametrize(
    "cipher",
    APPROVED_CIPHERS,
)
def test_approved_cipher(cipher):

    result = validate_cipher(
        cipher.name,
        cipher.protocol,
    )

    assert result == cipher


# ==========================================
# 2. Protocol Separation
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "name, protocol",
    [
        (
            "TLS_AES_256_GCM_SHA384",
            TLSProtocol.TLS12,
        ),
        (
            "TLS_CHACHA20_POLY1305_SHA256",
            TLSProtocol.TLS12,
        ),
        (
            "ECDHE-RSA-AES256-GCM-SHA384",
            TLSProtocol.TLS13,
        ),
        (
            "AES256-GCM-SHA384",
            TLSProtocol.TLS13,
        ),
    ],
)
def test_protocol_mismatch(name, protocol):

    with pytest.raises(CipherPolicyError):

        validate_cipher(name, protocol)


# ==========================================
# 3. Unsafe Cipher Expressions
# 10 tests
# ==========================================

@pytest.mark.parametrize(
    "name",
    [
        "ALL",
        "DEFAULT",
        "HIGH",
        "@SECLEVEL=0",
        "aNULL",
        "eNULL",
        "AES256-SHA",
        "ALL:!aNULL",
        "-connect",
        "ECDHE-RSA-AES256-GCM-SHA384;echo",
    ],
)
def test_reject_cipher_expressions(name):

    with pytest.raises(CipherPolicyError):

        validate_cipher(
            name,
            TLSProtocol.TLS12,
        )


# ==========================================
# 4. Restricted Command Arguments
# 2 tests
# ==========================================

def test_tls13_arguments():

    assert build_cipher_arguments(
        "TLS_AES_256_GCM_SHA384",
        TLSProtocol.TLS13,
    ) == (
        "-ciphersuites",
        "TLS_AES_256_GCM_SHA384",
    )


def test_tls12_arguments():

    assert build_cipher_arguments(
        "ECDHE-RSA-AES256-GCM-SHA384",
        TLSProtocol.TLS12,
    ) == (
        "-cipher",
        "ECDHE-RSA-AES256-GCM-SHA384",
    )


# ==========================================
# 5. Candidate Selection
# 6 tests
# ==========================================

def test_select_all_candidates(inventory):

    selected = select_cipher_candidates(
        inventory
    )

    assert len(selected) == 12

    assert selected == APPROVED_CIPHERS


def test_select_tls13_only(inventory):

    selected = select_cipher_candidates(
        inventory,
        protocol=TLSProtocol.TLS13,
    )

    assert selected == TLS13_CIPHERS


def test_select_tls12_only(inventory):

    selected = select_cipher_candidates(
        inventory,
        protocol=TLSProtocol.TLS12,
    )

    assert selected == TLS12_CIPHERS


def test_candidate_limit(inventory):

    selected = select_cipher_candidates(
        inventory,
        max_candidates=5,
    )

    assert len(selected) == 5


def test_exclude_legacy_cipher(inventory):

    selected = select_cipher_candidates(
        inventory,
        include_legacy=False,
    )

    assert len(selected) == 11

    assert all(
        cipher.security_profile
        != "LEGACY_STATIC_RSA"
        for cipher in selected
    )


def test_empty_local_inventory():

    inventory = OpenSSLCipherInventory(
        ciphers=()
    )

    assert select_cipher_candidates(
        inventory
    ) == ()


# ==========================================
# 6. Invalid Candidate Limits
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "limit",
    [
        0,
        -1,
        13,
        True,
    ],
)
def test_invalid_candidate_limit(
    inventory,
    limit,
):

    with pytest.raises(CipherPolicyError):

        select_cipher_candidates(
            inventory,
            max_candidates=limit,
        )


# ==========================================
# 7. Local Availability Enforcement
# 2 tests
# ==========================================

def test_unapproved_local_cipher():

    inventory = parse_openssl_ciphers(
        "AES256-SHA TLSv1 "
        "Kx=RSA Au=RSA "
        "Enc=AES(256) Mac=SHA1"
    )

    assert select_cipher_candidates(
        inventory
    ) == ()


def test_partial_local_inventory():

    inventory = parse_openssl_ciphers(
        "TLS_AES_256_GCM_SHA384 TLSv1.3 "
        "Kx=any Au=any "
        "Enc=AESGCM(256) Mac=AEAD"
    )

    selected = select_cipher_candidates(
        inventory
    )

    assert len(selected) == 1

    assert selected[0].name == (
        "TLS_AES_256_GCM_SHA384"
    )
