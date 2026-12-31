import pytest

from app.services.openssl_groups import (
    OpenSSLGroupInventory,
    parse_tls_groups,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
)

from app.services.tls_group_policy import (
    APPROVED_CLASSICAL_GROUPS,
    MAX_GROUP_CANDIDATES,
    GroupPolicyError,
    validate_group,
    build_group_arguments,
    select_group_candidates,
)


TLS13 = TLSProtocol.TLS13

TLS12 = TLSProtocol.TLS12


def make_inventory(names):

    return OpenSSLGroupInventory(
        tls_groups=parse_tls_groups(
            ":".join(names)
        ),
        provider_kems=(),
    )


@pytest.fixture
def inventory():

    return make_inventory([
        group.name
        for group in APPROVED_CLASSICAL_GROUPS
    ] + [
        "X25519MLKEM768",
        "MLKEM768",
        "ffdhe8192",
    ])


# ==========================================
# 1. Approved Group Validation
# 7 tests
# ==========================================

@pytest.mark.parametrize(
    "group",
    APPROVED_CLASSICAL_GROUPS,
)
def test_approved_group(group):

    result = validate_group(
        group.name,
        TLS13,
    )

    assert result == group

    assert result.classification == "CLASSICAL"


# ==========================================
# 2. Restricted Arguments
# 7 tests
# ==========================================

@pytest.mark.parametrize(
    "group",
    APPROVED_CLASSICAL_GROUPS,
)
def test_group_arguments(group):

    assert build_group_arguments(
        group.name,
        TLS13,
    ) == (
        "-groups",
        group.name,
    )


# ==========================================
# 3. Unsafe and Unapproved Groups
# 12 tests
# ==========================================

@pytest.mark.parametrize(
    "name",
    [
        "",
        None,
        "ALL",
        "DEFAULT",
        "X25519:secp256r1",
        "X25519,MLKEM768",
        "X25519;echo test",
        "-connect",
        "X25519\n-groups",
        "X25519\x00",
        "X25519MLKEM768",
        "MLKEM768",
    ],
)
def test_unapproved_group(name):

    with pytest.raises(GroupPolicyError):

        build_group_arguments(
            name,
            TLS13,
        )


# ==========================================
# 4. Protocol Enforcement
# 3 tests
# ==========================================

@pytest.mark.parametrize(
    "protocol",
    [
        TLS12,
        "TLSv1.3",
        None,
    ],
)
def test_invalid_protocol(protocol):

    with pytest.raises(GroupPolicyError):

        validate_group(
            "X25519",
            protocol,
        )


# ==========================================
# 5. Local Capability Selection
# 6 tests
# ==========================================

def test_all_approved_groups(inventory):

    selected = select_group_candidates(
        inventory
    )

    assert selected == (
        APPROVED_CLASSICAL_GROUPS
    )

    assert len(selected) == 7


def test_partial_inventory():

    inventory = make_inventory([
        "X25519",
        "secp384r1",
    ])

    selected = select_group_candidates(
        inventory
    )

    assert tuple(
        group.name for group in selected
    ) == (
        "X25519",
        "secp384r1",
    )


def test_no_approved_groups():

    inventory = make_inventory([
        "X25519MLKEM768",
        "MLKEM768",
    ])

    assert select_group_candidates(
        inventory
    ) == ()


def test_ffdhe_excluded(inventory):

    selected = select_group_candidates(
        inventory,
        include_ffdhe=False,
    )

    assert len(selected) == 5

    assert all(
        group.family == "ECDHE"
        for group in selected
    )


def test_candidate_limit(inventory):

    selected = select_group_candidates(
        inventory,
        max_candidates=3,
    )

    assert selected == (
        APPROVED_CLASSICAL_GROUPS[:3]
    )


def test_case_insensitive_local_inventory():

    inventory = make_inventory([
        "x25519",
        "SECP256R1",
    ])

    selected = select_group_candidates(
        inventory
    )

    assert tuple(
        group.name for group in selected
    ) == (
        "X25519",
        "secp256r1",
    )


# ==========================================
# 6. Invalid Candidate Limits
# 4 tests
# ==========================================

@pytest.mark.parametrize(
    "limit",
    [
        0,
        -1,
        MAX_GROUP_CANDIDATES + 1,
        True,
    ],
)
def test_invalid_candidate_limit(
    inventory,
    limit,
):

    with pytest.raises(GroupPolicyError):

        select_group_candidates(
            inventory,
            max_candidates=limit,
        )


# ==========================================
# 7. Invalid FFDHE Policy
# 1 test
# ==========================================

def test_invalid_ffdhe_policy(inventory):

    with pytest.raises(GroupPolicyError):

        select_group_candidates(
            inventory,
            include_ffdhe="yes",
        )
