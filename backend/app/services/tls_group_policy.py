from dataclasses import dataclass

from app.services.openssl_groups import (
    OpenSSLGroupInventory,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
)


MAX_GROUP_CANDIDATES = 7


class GroupPolicyError(ValueError):
    pass


# ==========================================
# 1. Approved Group Model
# ==========================================

@dataclass(frozen=True, slots=True)
class ApprovedGroup:

    name: str

    family: str

    classification: str

    classical_security_bits: int


# ==========================================
# 2. Classical Group Registry
# ==========================================

APPROVED_CLASSICAL_GROUPS = (
    ApprovedGroup(
        "X25519",
        "ECDHE",
        "CLASSICAL",
        128,
    ),
    ApprovedGroup(
        "secp256r1",
        "ECDHE",
        "CLASSICAL",
        128,
    ),
    ApprovedGroup(
        "X448",
        "ECDHE",
        "CLASSICAL",
        224,
    ),
    ApprovedGroup(
        "secp384r1",
        "ECDHE",
        "CLASSICAL",
        192,
    ),
    ApprovedGroup(
        "secp521r1",
        "ECDHE",
        "CLASSICAL",
        256,
    ),
    ApprovedGroup(
        "ffdhe2048",
        "FFDHE",
        "CLASSICAL",
        112,
    ),
    ApprovedGroup(
        "ffdhe3072",
        "FFDHE",
        "CLASSICAL",
        128,
    ),
)


# ==========================================
# 3. Exact Group Validation
# ==========================================

def validate_group(
    name: str,
    protocol: TLSProtocol,
) -> ApprovedGroup:

    if protocol is not TLSProtocol.TLS13:

        raise GroupPolicyError(
            "Group probing requires TLS 1.3."
        )

    if (
        not isinstance(name, str)
        or not name
        or len(name) > 128
    ):

        raise GroupPolicyError(
            "Invalid group name."
        )

    for group in APPROVED_CLASSICAL_GROUPS:

        if name == group.name:

            return group

    raise GroupPolicyError(
        "Group is not approved."
    )


# ==========================================
# 4. Restricted OpenSSL Arguments
# ==========================================

def build_group_arguments(
    name: str,
    protocol: TLSProtocol,
) -> tuple[str, ...]:

    group = validate_group(
        name,
        protocol,
    )

    return (
        "-groups",
        group.name,
    )


# ==========================================
# 5. Local Capability Intersection
# ==========================================

def select_group_candidates(
    inventory: OpenSSLGroupInventory,
    *,
    max_candidates: int = MAX_GROUP_CANDIDATES,
    include_ffdhe: bool = True,
) -> tuple[ApprovedGroup, ...]:

    if not isinstance(
        inventory,
        OpenSSLGroupInventory,
    ):

        raise GroupPolicyError(
            "Invalid local group inventory."
        )

    if (
        type(max_candidates) is not int
        or not 1 <= max_candidates
        <= MAX_GROUP_CANDIDATES
    ):

        raise GroupPolicyError(
            "Invalid group candidate limit."
        )

    if type(include_ffdhe) is not bool:

        raise GroupPolicyError(
            "Invalid FFDHE policy."
        )

    available = {
        group.name.lower()
        for group in inventory.tls_groups
        if group.classification == "CLASSICAL"
    }

    selected = []

    for group in APPROVED_CLASSICAL_GROUPS:

        if (
            not include_ffdhe
            and group.family == "FFDHE"
        ):

            continue

        if group.name.lower() not in available:

            continue

        selected.append(group)

        if len(selected) >= max_candidates:

            break

    return tuple(selected)
