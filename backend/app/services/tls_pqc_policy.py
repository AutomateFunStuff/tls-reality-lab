from dataclasses import dataclass

from app.services.openssl_groups import (
    OpenSSLGroupInventory,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
)


MAX_PQC_CANDIDATES = 6


class PQCPolicyError(ValueError):
    """Invalid or unapproved PQC policy input."""


# ==========================================
# 1. Approved PQC Group Metadata
# ==========================================

@dataclass(frozen=True, slots=True)
class ApprovedPQCGroup:

    name: str

    classification: str

    family: str

    classical_component: str | None

    pqc_component: str

    kem_security_category: int


# ==========================================
# 2. Hybrid PQC Registry
# ==========================================

APPROVED_HYBRID_GROUPS = (

    ApprovedPQCGroup(
        name="X25519MLKEM768",
        classification="HYBRID",
        family="ECDHE_ML_KEM",
        classical_component="X25519",
        pqc_component="ML-KEM-768",
        kem_security_category=3,
    ),

    ApprovedPQCGroup(
        name="SecP256r1MLKEM768",
        classification="HYBRID",
        family="ECDHE_ML_KEM",
        classical_component="secp256r1",
        pqc_component="ML-KEM-768",
        kem_security_category=3,
    ),

    ApprovedPQCGroup(
        name="SecP384r1MLKEM1024",
        classification="HYBRID",
        family="ECDHE_ML_KEM",
        classical_component="secp384r1",
        pqc_component="ML-KEM-1024",
        kem_security_category=5,
    ),
)


# ==========================================
# 3. Standalone PQC Registry
# ==========================================

APPROVED_STANDALONE_GROUPS = (

    ApprovedPQCGroup(
        name="MLKEM512",
        classification="POST_QUANTUM",
        family="ML_KEM",
        classical_component=None,
        pqc_component="ML-KEM-512",
        kem_security_category=1,
    ),

    ApprovedPQCGroup(
        name="MLKEM768",
        classification="POST_QUANTUM",
        family="ML_KEM",
        classical_component=None,
        pqc_component="ML-KEM-768",
        kem_security_category=3,
    ),

    ApprovedPQCGroup(
        name="MLKEM1024",
        classification="POST_QUANTUM",
        family="ML_KEM",
        classical_component=None,
        pqc_component="ML-KEM-1024",
        kem_security_category=5,
    ),
)


APPROVED_PQC_GROUPS = (
    APPROVED_HYBRID_GROUPS
    + APPROVED_STANDALONE_GROUPS
)


# ==========================================
# 4. Strict Group Validation
# ==========================================

def validate_pqc_group(
    name: str,
    protocol: TLSProtocol,
) -> ApprovedPQCGroup:

    if protocol is not TLSProtocol.TLS13:

        raise PQCPolicyError(
            "PQC_GROUP_REQUIRES_TLS13"
        )

    if (
        not isinstance(name, str)
        or not name
        or len(name) > 128
    ):

        raise PQCPolicyError(
            "INVALID_PQC_GROUP"
        )

    for group in APPROVED_PQC_GROUPS:

        if name == group.name:

            return group

    raise PQCPolicyError(
        "PQC_GROUP_NOT_APPROVED"
    )


# ==========================================
# 5. Restricted OpenSSL Arguments
# ==========================================

def build_pqc_group_arguments(
    name: str,
    protocol: TLSProtocol,
) -> tuple[str, str]:

    group = validate_pqc_group(
        name,
        protocol,
    )

    return (
        "-groups",
        group.name,
    )


# ==========================================
# 6. Local Capability Selection
# ==========================================

def select_pqc_candidates(
    inventory: OpenSSLGroupInventory,
    *,
    max_candidates: int = MAX_PQC_CANDIDATES,
    include_hybrid: bool = True,
    include_standalone: bool = True,
) -> tuple[ApprovedPQCGroup, ...]:

    if not isinstance(
        inventory,
        OpenSSLGroupInventory,
    ):

        raise PQCPolicyError(
            "INVALID_GROUP_INVENTORY"
        )

    if (
        type(max_candidates) is not int
        or not 1 <= max_candidates
        <= MAX_PQC_CANDIDATES
    ):

        raise PQCPolicyError(
            "INVALID_PQC_CANDIDATE_LIMIT"
        )

    if type(include_hybrid) is not bool:

        raise PQCPolicyError(
            "INVALID_HYBRID_POLICY"
        )

    if type(include_standalone) is not bool:

        raise PQCPolicyError(
            "INVALID_STANDALONE_POLICY"
        )

    available = {
        (
            group.name.lower(),
            group.classification,
        )
        for group in inventory.tls_groups
    }

    selected = []

    for group in APPROVED_PQC_GROUPS:

        if (
            group.classification == "HYBRID"
            and not include_hybrid
        ):

            continue

        if (
            group.classification == "POST_QUANTUM"
            and not include_standalone
        ):

            continue

        identity = (
            group.name.lower(),
            group.classification,
        )

        if identity not in available:

            continue

        selected.append(group)

        if len(selected) >= max_candidates:

            break

    return tuple(selected)
