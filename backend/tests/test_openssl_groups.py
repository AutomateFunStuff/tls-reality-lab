from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from app.services.openssl_groups import (
    OpenSSLGroupError,
    classify_tls_group,
    parse_tls_groups,
    parse_provider_kems,
    detect_openssl_groups,
    OpenSSLGroupInventory,
)

from app.services.openssl_executor import (
    OpenSSLOperation,
    OpenSSLResult,
    OpenSSLExecutionError,
)


TLS_GROUP_OUTPUT = (
    "secp256r1:secp384r1:secp521r1:"
    "x25519:x448:"
    "brainpoolP256r1tls13:"
    "brainpoolP384r1tls13:"
    "brainpoolP512r1tls13:"
    "ffdhe2048:ffdhe3072:ffdhe4096:"
    "ffdhe6144:ffdhe8192:"
    "MLKEM512:MLKEM768:MLKEM1024:"
    "SecP256r1MLKEM768:"
    "X25519MLKEM768:"
    "SecP384r1MLKEM1024"
)


KEM_OUTPUT = """
X25519MLKEM768 @ default
X448MLKEM1024 @ default
SecP256r1MLKEM768 @ default
SecP384r1MLKEM1024 @ default
{ 2.16.840.1.101.3.4.4.1, ML-KEM-512, MLKEM512 } @ default
{ 2.16.840.1.101.3.4.4.2, ML-KEM-768, MLKEM768 } @ default
{ 2.16.840.1.101.3.4.4.3, ML-KEM-1024, MLKEM1024 } @ default
"""


def make_inventory():

    return OpenSSLGroupInventory(
        tls_groups=parse_tls_groups(
            TLS_GROUP_OUTPUT
        ),
        provider_kems=parse_provider_kems(
            KEM_OUTPUT
        ),
    )


# ==========================================
# 1. Classical classification - 8 tests
# ==========================================

@pytest.mark.parametrize(
    "name,family",
    [
        ("x25519", "ECDHE"),
        ("X448", "ECDHE"),
        ("secp256r1", "ECDHE"),
        ("secp384r1", "ECDHE"),
        ("secp521r1", "ECDHE"),
        ("brainpoolP256r1tls13", "ECDHE"),
        ("ffdhe2048", "FFDHE"),
        ("ffdhe8192", "FFDHE"),
    ],
)
def test_classical_groups(name, family):

    result = classify_tls_group(name)

    assert result.classification == "CLASSICAL"

    assert result.family == family

    assert result.pqc_component is None

    assert result.kem_security_category is None


# ==========================================
# 2. PQC classification - 3 tests
# ==========================================

@pytest.mark.parametrize(
    "name,component,category",
    [
        ("MLKEM512", "ML-KEM-512", 1),
        ("MLKEM768", "ML-KEM-768", 3),
        ("MLKEM1024", "ML-KEM-1024", 5),
    ],
)
def test_pqc_groups(name, component, category):

    result = classify_tls_group(name)

    assert result.classification == "POST_QUANTUM"

    assert result.classical_component is None

    assert result.pqc_component == component

    assert result.kem_security_category == category


# ==========================================
# 3. Hybrid classification - 3 tests
# ==========================================

@pytest.mark.parametrize(
    "name,classical,pqc,category",
    [
        (
            "X25519MLKEM768",
            "X25519",
            "ML-KEM-768",
            3,
        ),
        (
            "SecP256r1MLKEM768",
            "secp256r1",
            "ML-KEM-768",
            3,
        ),
        (
            "SecP384r1MLKEM1024",
            "secp384r1",
            "ML-KEM-1024",
            5,
        ),
    ],
)
def test_hybrid_groups(
    name,
    classical,
    pqc,
    category,
):

    result = classify_tls_group(name)

    assert result.classification == "HYBRID"

    assert result.classical_component == classical

    assert result.pqc_component == pqc

    assert result.kem_security_category == category


# ==========================================
# 4. Unknown algorithms - 3 tests
# ==========================================

@pytest.mark.parametrize(
    "name",
    [
        "FuturePQCGroup",
        "MLKEM9999",
        "X448MLKEM1024",
    ],
)
def test_unknown_groups(name):

    result = classify_tls_group(name)

    assert result.classification == "UNKNOWN"

    assert result.kem_security_category is None


# ==========================================
# 5. Invalid input - 7 tests
# ==========================================

@pytest.mark.parametrize(
    "output",
    [
        "",
        None,
        "x25519::MLKEM768",
        "x25519;invalid",
        "x25519:--invalid option",
        "A" * 129,
        ":".join(["x25519"] * 257),
    ],
)
def test_invalid_group_output(output):

    with pytest.raises(OpenSSLGroupError):

        parse_tls_groups(output)


# ==========================================
# 6. Inventory processing - 8 tests
# ==========================================

def test_total_groups():

    assert make_inventory().total_groups == 19


def test_classical_count():

    assert len(
        make_inventory().classical_groups
    ) == 13


def test_hybrid_count():

    assert len(
        make_inventory().hybrid_groups
    ) == 3


def test_pqc_count():

    assert len(
        make_inventory().pqc_groups
    ) == 3


def test_unknown_count():

    assert len(
        make_inventory().unknown_groups
    ) == 0


def test_duplicate_groups_removed():

    groups = parse_tls_groups(
        "x25519:X25519:x25519"
    )

    assert len(groups) == 1


def test_group_immutable():

    group = classify_tls_group("x25519")

    with pytest.raises(FrozenInstanceError):

        group.name = "modified"


def test_tls_group_lookup():

    inventory = make_inventory()

    assert inventory.has_tls_group(
        "x25519mlkem768"
    )

    assert not inventory.has_tls_group(
        "X448MLKEM1024"
    )


# ==========================================
# 7. Provider metadata - 5 tests
# ==========================================

def test_provider_entry_count():

    assert len(
        parse_provider_kems(KEM_OUTPUT)
    ) == 7


def test_provider_alias_lookup():

    inventory = make_inventory()

    assert inventory.has_provider_kem(
        "ML-KEM-768"
    )

    assert inventory.has_provider_kem(
        "MLKEM768"
    )

    assert inventory.has_provider_kem(
        "2.16.840.1.101.3.4.4.2"
    )


def test_provider_only_algorithm():

    inventory = make_inventory()

    assert inventory.has_provider_kem(
        "X448MLKEM1024"
    )

    assert not inventory.has_tls_group(
        "X448MLKEM1024"
    )


def test_provider_name():

    entries = parse_provider_kems(
        "MLKEM768 @ default"
    )

    assert entries[0].provider == "default"


def test_invalid_provider_output():

    with pytest.raises(OpenSSLGroupError):

        parse_provider_kems(
            "Invalid provider output"
        )


# ==========================================
# 8. Executor integration - 3 tests
# ==========================================

def test_detect_groups():

    with patch(
        "app.services.openssl_groups.execute_openssl",
        side_effect=[
            OpenSSLResult(
                operation=OpenSSLOperation.TLS_GROUPS,
                output=TLS_GROUP_OUTPUT,
            ),
            OpenSSLResult(
                operation=OpenSSLOperation.KEM_ALGORITHMS,
                output=KEM_OUTPUT,
            ),
        ],
    ) as mocked:

        result = detect_openssl_groups()

        assert result.total_groups == 19

        assert mocked.call_count == 2


def test_custom_binary_forwarded():

    binary = "/trusted/bin/openssl"

    with patch(
        "app.services.openssl_groups.execute_openssl",
        side_effect=[
            OpenSSLResult(
                operation=OpenSSLOperation.TLS_GROUPS,
                output=TLS_GROUP_OUTPUT,
            ),
            OpenSSLResult(
                operation=OpenSSLOperation.KEM_ALGORITHMS,
                output=KEM_OUTPUT,
            ),
        ],
    ) as mocked:

        detect_openssl_groups(binary=binary)

        for call in mocked.call_args_list:

            assert call.kwargs["binary"] == binary


def test_executor_failure():

    with patch(
        "app.services.openssl_groups.execute_openssl",
        side_effect=OpenSSLExecutionError(
            "Discovery failed."
        ),
    ):

        with pytest.raises(OpenSSLExecutionError):

            detect_openssl_groups()
