import pytest

from app.services.openssl_groups import (
    OpenSSLGroupInventory,
    parse_tls_groups,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
)

from app.services.tls_pqc_policy import (
    APPROVED_PQC_GROUPS,
    APPROVED_HYBRID_GROUPS,
    APPROVED_STANDALONE_GROUPS,
    MAX_PQC_CANDIDATES,
    PQCPolicyError,
    validate_pqc_group,
    build_pqc_group_arguments,
    select_pqc_candidates,
)


TLS13 = TLSProtocol.TLS13

GROUP_NAMES = tuple(
    group.name
    for group in APPROVED_PQC_GROUPS
)


def make_inventory(names):

    groups = (
        parse_tls_groups(":".join(names))
        if names
        else ()
    )

    return OpenSSLGroupInventory(
        tls_groups=groups,
        provider_kems=(),
    )


# ==========================================
# 1. Approved Registry
# 6 tests
# ==========================================

@pytest.mark.parametrize(
    "name,classification,category",
    [
        ("X25519MLKEM768", "HYBRID", 3),
        ("SecP256r1MLKEM768", "HYBRID", 3),
        ("SecP384r1MLKEM1024", "HYBRID", 5),
        ("MLKEM512", "POST_QUANTUM", 1),
        ("MLKEM768", "POST_QUANTUM", 3),
        ("MLKEM1024", "POST_QUANTUM", 5),
    ],
)
def test_approved_pqc_groups(
    name,
    classification,
    category,
):

    group = validate_pqc_group(
        name,
        TLS13,
    )

    assert group.name == name

    assert group.classification == classification

    assert group.kem_security_category == category

    assert group.pqc_component.startswith(
        "ML-KEM-"
    )

    if classification == "HYBRID":

        assert group.classical_component is not None

        assert group.family == "ECDHE_ML_KEM"

    else:

        assert group.classical_component is None

        assert group.family == "ML_KEM"


# ==========================================
# 2. Restricted Arguments
# 6 tests
# ==========================================

@pytest.mark.parametrize("name", GROUP_NAMES)
def test_pqc_group_arguments(name):

    assert build_pqc_group_arguments(
        name,
        TLS13,
    ) == (
        "-groups",
        name,
    )


# ==========================================
# 3. Invalid or Unapproved Groups
# 12 tests
# ==========================================

@pytest.mark.parametrize(
    "name",
    [
        "",
        None,
        "ALL",
        "DEFAULT",
        "X25519",
        "ffdhe2048",
        "X448MLKEM1024",
        "X25519:MLKEM768",
        "MLKEM768;command",
        "-connect",
        "MLKEM768\n",
        "MLKEM768\x00",
    ],
)
def test_unapproved_groups(name):

    with pytest.raises(PQCPolicyError):

        build_pqc_group_arguments(
            name,
            TLS13,
        )


# ==========================================
# 4. Protocol Restrictions
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "protocol",
    [
        TLSProtocol.TLS12,
        "TLSv1.3",
        None,
    ],
)
def test_pqc_protocol_restrictions(protocol):

    with pytest.raises(PQCPolicyError):

        validate_pqc_group(
            "X25519MLKEM768",
            protocol,
        )


# ==========================================
# 5. Candidate Selection
# 7 tests
# ==========================================

def test_select_all_pqc_groups():

    inventory = make_inventory(
        GROUP_NAMES
    )

    assert select_pqc_candidates(
        inventory
    ) == APPROVED_PQC_GROUPS


def test_select_partial_inventory():

    inventory = make_inventory(
        (
            "X25519",
            "X25519MLKEM768",
            "MLKEM768",
        )
    )

    selected = select_pqc_candidates(
        inventory
    )

    assert tuple(
        group.name
        for group in selected
    ) == (
        "X25519MLKEM768",
        "MLKEM768",
    )


def test_select_no_pqc_groups():

    inventory = make_inventory(
        ("X25519", "secp256r1")
    )

    assert select_pqc_candidates(
        inventory
    ) == ()


def test_select_hybrid_only():

    inventory = make_inventory(
        GROUP_NAMES
    )

    assert select_pqc_candidates(
        inventory,
        include_standalone=False,
    ) == APPROVED_HYBRID_GROUPS


def test_select_standalone_only():

    inventory = make_inventory(
        GROUP_NAMES
    )

    assert select_pqc_candidates(
        inventory,
        include_hybrid=False,
    ) == APPROVED_STANDALONE_GROUPS


def test_candidate_limit():

    inventory = make_inventory(
        GROUP_NAMES
    )

    assert select_pqc_candidates(
        inventory,
        max_candidates=2,
    ) == APPROVED_PQC_GROUPS[:2]


def test_case_insensitive_inventory():

    inventory = make_inventory(
        tuple(
            name.lower()
            for name in GROUP_NAMES
        )
    )

    assert select_pqc_candidates(
        inventory
    ) == APPROVED_PQC_GROUPS


# ==========================================
# 6. Invalid Candidate Limits
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "limit",
    [
        0,
        7,
        True,
        2.5,
    ],
)
def test_invalid_candidate_limits(limit):

    inventory = make_inventory(
        GROUP_NAMES
    )

    with pytest.raises(PQCPolicyError):

        select_pqc_candidates(
            inventory,
            max_candidates=limit,
        )


# ==========================================
# 7. Invalid Policy Flags
# 2 tests
# ==========================================

@pytest.mark.parametrize(
    "options",
    [
        {"include_hybrid": 1},
        {"include_standalone": "true"},
    ],
)
def test_invalid_policy_flags(options):

    inventory = make_inventory(
        GROUP_NAMES
    )

    with pytest.raises(PQCPolicyError):

        select_pqc_candidates(
            inventory,
            **options,
        )
