from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from app.services.openssl_ciphers import (
    OpenSSLCipherError,
    parse_cipher_line,
    parse_openssl_ciphers,
    classify_forward_secrecy,
    classify_quantum_key_establishment,
    detect_openssl_ciphers,
)

from app.services.openssl_executor import (
    OpenSSLOperation,
    OpenSSLResult,
    OpenSSLExecutionError,
)


TLS13_AES256 = (
    "TLS_AES_256_GCM_SHA384 TLSv1.3 "
    "Kx=any Au=any Enc=AESGCM(256) Mac=AEAD"
)

TLS13_AES128 = (
    "TLS_AES_128_GCM_SHA256 TLSv1.3 "
    "Kx=any Au=any Enc=AESGCM(128) Mac=AEAD"
)

TLS13_CHACHA = (
    "TLS_CHACHA20_POLY1305_SHA256 TLSv1.3 "
    "Kx=any Au=any "
    "Enc=CHACHA20/POLY1305(256) Mac=AEAD"
)

TLS12_ECDHE = (
    "ECDHE-RSA-AES256-GCM-SHA384 TLSv1.2 "
    "Kx=ECDH Au=RSA Enc=AESGCM(256) Mac=AEAD"
)

TLS12_DHE = (
    "DHE-RSA-AES128-GCM-SHA256 TLSv1.2 "
    "Kx=DH Au=RSA Enc=AESGCM(128) Mac=AEAD"
)

TLS12_RSA = (
    "AES256-GCM-SHA384 TLSv1.2 "
    "Kx=RSA Au=RSA Enc=AESGCM(256) Mac=AEAD"
)

TLS12_CBC = (
    "ECDHE-RSA-AES256-SHA384 TLSv1.2 "
    "Kx=ECDH Au=RSA Enc=AES(256) Mac=SHA384"
)

LEGACY = (
    "AES128-SHA SSLv3 "
    "Kx=RSA Au=RSA Enc=AES(128) Mac=SHA1"
)

SAMPLE = "\n".join([
    TLS13_AES256,
    TLS13_AES128,
    TLS13_CHACHA,
    TLS12_ECDHE,
    TLS12_DHE,
    TLS12_RSA,
    TLS12_CBC,
    LEGACY,
])


# 1. Cipher parsing - 8 tests

@pytest.mark.parametrize(
    "line,protocol,bits,aead",
    [
        (TLS13_AES256, "TLSv1.3", 256, True),
        (TLS13_AES128, "TLSv1.3", 128, True),
        (TLS13_CHACHA, "TLSv1.3", 256, True),
        (TLS12_ECDHE, "TLSv1.2", 256, True),
        (TLS12_DHE, "TLSv1.2", 128, True),
        (TLS12_RSA, "TLSv1.2", 256, True),
        (TLS12_CBC, "TLSv1.2", 256, False),
        (LEGACY, "SSLv3", 128, False),
    ],
)
def test_cipher_parsing(line, protocol, bits, aead):
    result = parse_cipher_line(line)

    assert result.protocol_label == protocol
    assert result.encryption_bits == bits
    assert result.is_aead is aead


# 2. Forward secrecy - 6 tests

@pytest.mark.parametrize(
    "name,protocol,kx,expected",
    [
        (
            "ECDHE-RSA-AES256-GCM-SHA384",
            "TLSv1.2", "ECDH",
            "EPHEMERAL_KEY_EXCHANGE",
        ),
        (
            "DHE-RSA-AES128-GCM-SHA256",
            "TLSv1.2", "DH",
            "EPHEMERAL_KEY_EXCHANGE",
        ),
        (
            "AES256-GCM-SHA384",
            "TLSv1.2", "RSA",
            "NOT_PROVIDED",
        ),
        (
            "TLS_AES_256_GCM_SHA384",
            "TLSv1.3", "any",
            "NEGOTIATION_DEPENDENT",
        ),
        (
            "UNKNOWN-CIPHER",
            "TLSv1.2", "unknown",
            "UNKNOWN",
        ),
        (
            "ECDH-RSA-AES128-SHA",
            "TLSv1.2", "ECDH",
            "UNKNOWN",
        ),
    ],
)
def test_forward_secrecy(name, protocol, kx, expected):
    assert classify_forward_secrecy(
        name, protocol, kx
    ) == expected


# 3. Quantum classification - 5 tests

@pytest.mark.parametrize(
    "protocol,kx,expected",
    [
        ("TLSv1.2", "RSA", "CLASSICAL"),
        ("TLSv1.2", "DH", "CLASSICAL"),
        ("TLSv1.2", "ECDH", "CLASSICAL"),
        ("TLSv1.3", "any", "NEGOTIATION_DEPENDENT"),
        ("TLSv1.2", "unknown", "UNKNOWN"),
    ],
)
def test_quantum_classification(protocol, kx, expected):
    assert classify_quantum_key_establishment(
        protocol, kx
    ) == expected


# 4. Invalid metadata - 8 tests

@pytest.mark.parametrize(
    "line",
    [
        "",
        None,
        "invalid cipher output",
        "AES256-GCM-SHA384",
        TLS13_AES256.replace("TLSv1.3", "TLSv9"),
        TLS13_AES256.replace("(256)", "(invalid)"),
        TLS13_AES256.replace("(256)", "(9999)"),
        TLS13_AES256.replace("Mac=AEAD", "Mac=SHA1"),
    ],
)
def test_invalid_cipher_metadata(line):
    with pytest.raises(OpenSSLCipherError):
        parse_cipher_line(line)


# 5. Inventory processing - 10 tests

def test_inventory_total():
    assert parse_openssl_ciphers(SAMPLE).total == 8


def test_tls13_inventory():
    result = parse_openssl_ciphers(SAMPLE)
    assert len(result.tls13_ciphers) == 3


def test_pre_tls13_inventory():
    result = parse_openssl_ciphers(SAMPLE)
    assert len(result.pre_tls13_ciphers) == 5


def test_aead_count():
    assert parse_openssl_ciphers(SAMPLE).aead_count == 6


def test_protocol_counts():
    result = parse_openssl_ciphers(SAMPLE)

    assert result.protocol_counts == {
        "TLSv1.3": 3,
        "TLSv1.2": 4,
        "SSLv3": 1,
    }


def test_duplicate_removed():
    result = parse_openssl_ciphers(
        TLS13_AES256 + "\n" + TLS13_AES256
    )
    assert result.total == 1


def test_conflicting_duplicate_rejected():
    conflicting = TLS13_AES256.replace(
        "(256)", "(128)"
    )

    with pytest.raises(OpenSSLCipherError):
        parse_openssl_ciphers(
            TLS13_AES256 + "\n" + conflicting
        )


def test_empty_inventory():
    with pytest.raises(OpenSSLCipherError):
        parse_openssl_ciphers("")


def test_excessive_output():
    with pytest.raises(OpenSSLCipherError):
        parse_openssl_ciphers("A" * 262145)


def test_immutable_cipher():
    result = parse_cipher_line(TLS13_AES256)

    with pytest.raises(FrozenInstanceError):
        result.name = "modified"


# 6. Executor integration - 3 tests

def test_detect_ciphers():
    with patch(
        "app.services.openssl_ciphers.execute_openssl",
        return_value=OpenSSLResult(
            operation=OpenSSLOperation.TLS_CIPHERS,
            output=SAMPLE,
        ),
    ) as mocked:

        result = detect_openssl_ciphers()

        assert result.total == 8

        mocked.assert_called_once_with(
            OpenSSLOperation.TLS_CIPHERS,
            binary=None,
        )


def test_custom_binary():
    with patch(
        "app.services.openssl_ciphers.execute_openssl",
        return_value=OpenSSLResult(
            operation=OpenSSLOperation.TLS_CIPHERS,
            output=SAMPLE,
        ),
    ) as mocked:

        detect_openssl_ciphers(
            binary="/trusted/bin/openssl"
        )

        mocked.assert_called_once_with(
            OpenSSLOperation.TLS_CIPHERS,
            binary="/trusted/bin/openssl",
        )


def test_executor_failure():
    with patch(
        "app.services.openssl_ciphers.execute_openssl",
        side_effect=OpenSSLExecutionError(
            "Execution failed."
        ),
    ):
        with pytest.raises(OpenSSLExecutionError):
            detect_openssl_ciphers()
