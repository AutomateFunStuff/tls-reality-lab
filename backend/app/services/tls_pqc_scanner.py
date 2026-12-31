import time

from dataclasses import dataclass

from app.security.destination_pinning import (
    PinnedDestination,
    prepare_destination,
)

from app.services.openssl_groups import (
    detect_openssl_groups,
)

from app.services.scan_budget import (
    ScanBudget,
    ScanBudgetExhausted,
    BudgetReason,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
)

from app.services.tls_pqc_policy import (
    APPROVED_PQC_GROUPS,
    select_pqc_candidates,
)

from app.services.tls_pqc_executor import (
    execute_pqc_probe,
)

from app.services.tls_pqc_intelligence import (
    PQCNegotiationFinding,
    PQCNegotiationOutcome,
    PQCNotTestedReason,
    assess_pqc_probe,
    make_untested_pqc_finding,
)


class PQCScannerError(ValueError):
    """Invalid PQC scanner configuration."""


# ==========================================
# 1. Structured PQC Scan Report
# ==========================================

@dataclass(frozen=True, slots=True)
class PQCScanReport:

    hostname: str

    ip_address: str

    address_family: str

    port: int

    local_group_count: int

    findings: tuple[PQCNegotiationFinding, ...]

    duration_seconds: float

    source: str = "LIVE_TLS_PROBE"

    @property
    def approved_candidates(self):

        return len(self.findings)

    @property
    def tested_candidates(self):

        return sum(
            finding.outcome
            is not PQCNegotiationOutcome.NOT_TESTED
            for finding in self.findings
        )

    @property
    def negotiated_candidates(self):

        return sum(
            finding.negotiation_confirmed
            for finding in self.findings
        )

    @property
    def unconfirmed_candidates(self):

        return (
            self.tested_candidates
            - self.negotiated_candidates
        )

    @property
    def not_tested_candidates(self):

        return (
            self.approved_candidates
            - self.tested_candidates
        )

    @property
    def coverage_percent(self):

        if not self.approved_candidates:

            return 0.0

        return round(
            self.tested_candidates
            / self.approved_candidates
            * 100,
            2,
        )

    @property
    def coverage_status(self):

        if not self.tested_candidates:

            return "NOT_TESTED"

        if self.not_tested_candidates:

            return "PARTIAL"

        return "COMPLETE"

    @property
    def negotiated_hybrid_groups(self):

        return tuple(
            finding.negotiated_group
            for finding in self.findings
            if finding.negotiation_confirmed
            and finding.pqc_key_establishment
            == "HYBRID"
        )

    @property
    def negotiated_standalone_groups(self):

        return tuple(
            finding.negotiated_group
            for finding in self.findings
            if finding.negotiation_confirmed
            and finding.pqc_key_establishment
            == "STANDALONE_PQC"
        )

    @property
    def unavailable_groups(self):

        return tuple(
            finding.requested_group
            for finding in self.findings
            if finding.outcome
            is PQCNegotiationOutcome.NOT_TESTED
            and finding.reason_code
            == "NOT_LOCALLY_AVAILABLE"
        )

    @property
    def pqc_key_establishment_observed(self):

        return self.negotiated_candidates > 0

    def to_dict(self):

        return {
            "source": self.source,
            "coverage_status": self.coverage_status,
            "destination": {
                "hostname": self.hostname,
                "ip_address": self.ip_address,
                "address_family": self.address_family,
                "port": self.port,
            },
            "summary": {
                "local_group_count": (
                    self.local_group_count
                ),
                "approved_candidates": (
                    self.approved_candidates
                ),
                "tested_candidates": (
                    self.tested_candidates
                ),
                "negotiated_candidates": (
                    self.negotiated_candidates
                ),
                "unconfirmed_candidates": (
                    self.unconfirmed_candidates
                ),
                "not_tested_candidates": (
                    self.not_tested_candidates
                ),
                "coverage_percent": (
                    self.coverage_percent
                ),
                "negotiated_hybrid_groups": list(
                    self.negotiated_hybrid_groups
                ),
                "negotiated_standalone_groups": list(
                    self.negotiated_standalone_groups
                ),
                "pqc_key_establishment_observed": (
                    self.pqc_key_establishment_observed
                ),
                "authentication_readiness": (
                    "NOT_ASSESSED"
                ),
                "certificate_chain_readiness": (
                    "NOT_ASSESSED"
                ),
                "overall_pqc_readiness": (
                    "NOT_ASSESSED"
                ),
            },
            "unavailable_groups": list(
                self.unavailable_groups
            ),
            "findings": [
                finding.to_dict()
                for finding in self.findings
            ],
            "duration_seconds": (
                self.duration_seconds
            ),
            "limitations": [
                "Only approved TLS 1.3 groups are tested.",
                "Coverage measures attempted candidates.",
                "Unconfirmed negotiation does not prove absence.",
                "Local availability does not prove remote support.",
                "PQC key establishment does not establish PQC authentication.",
                "HNDL mitigation is conditional.",
                "Results apply to the pinned endpoint and scan time.",
            ],
        }


# ==========================================
# 2. Shared Budget Scheduling
# ==========================================

def wait_for_pqc_probe(budget: ScanBudget):

    snapshot = budget.snapshot()

    if snapshot.remaining_seconds <= 0:

        raise ScanBudgetExhausted(
            BudgetReason.DEADLINE_EXCEEDED
        )

    if snapshot.active:

        raise ScanBudgetExhausted(
            BudgetReason.PROBE_ACTIVE
        )

    if snapshot.remaining_probes <= 0:

        raise ScanBudgetExhausted(
            BudgetReason.PROBE_LIMIT_REACHED
        )

    delay = snapshot.retry_after_seconds

    if delay >= snapshot.remaining_seconds:

        raise ScanBudgetExhausted(
            BudgetReason.DEADLINE_EXCEEDED
        )

    if delay > 0:

        time.sleep(delay)


# ==========================================
# 3. Scanner Configuration Validation
# ==========================================

def validate_scanner_options(
    budget,
    include_hybrid,
    include_standalone,
):

    if not isinstance(budget, ScanBudget):

        raise PQCScannerError(
            "INVALID_SCAN_BUDGET"
        )

    if type(include_hybrid) is not bool:

        raise PQCScannerError(
            "INVALID_HYBRID_POLICY"
        )

    if type(include_standalone) is not bool:

        raise PQCScannerError(
            "INVALID_STANDALONE_POLICY"
        )


# ==========================================
# 4. Scan an Already Pinned Destination
# ==========================================

def scan_pinned_pqc(
    destination: PinnedDestination,
    *,
    budget: ScanBudget,
    binary=None,
    ca_bundle=None,
    include_hybrid: bool = True,
    include_standalone: bool = True,
) -> PQCScanReport:

    validate_scanner_options(
        budget,
        include_hybrid,
        include_standalone,
    )

    if not isinstance(
        destination,
        PinnedDestination,
    ):

        raise PQCScannerError(
            "INVALID_PINNED_DESTINATION"
        )

    started = time.monotonic()

    inventory = detect_openssl_groups(
        binary=binary
    )

    available = {
        group.name
        for group in select_pqc_candidates(
            inventory
        )
    }

    findings = []

    for group in APPROVED_PQC_GROUPS:

        excluded = (
            (
                group.classification == "HYBRID"
                and not include_hybrid
            )
            or (
                group.classification == "POST_QUANTUM"
                and not include_standalone
            )
        )

        if excluded:

            findings.append(
                make_untested_pqc_finding(
                    group.name,
                    PQCNotTestedReason.POLICY_EXCLUDED,
                )
            )

            continue

        if group.name not in available:

            findings.append(
                make_untested_pqc_finding(
                    group.name,
                    PQCNotTestedReason.NOT_LOCALLY_AVAILABLE,
                )
            )

            continue

        try:

            wait_for_pqc_probe(budget)

            probe = execute_pqc_probe(
                destination,
                TLSProtocol.TLS13,
                group.name,
                budget=budget,
                binary=binary,
                ca_bundle=ca_bundle,
            )

        except ScanBudgetExhausted as error:

            findings.append(
                make_untested_pqc_finding(
                    group.name,
                    error.reason,
                )
            )

            continue

        finding = assess_pqc_probe(
            group.name,
            probe,
        )

        del probe

        findings.append(finding)

    return PQCScanReport(
        hostname=destination.hostname,
        ip_address=destination.ip_address,
        address_family=destination.address_family,
        port=destination.port,
        local_group_count=inventory.total_groups,
        findings=tuple(findings),
        duration_seconds=round(
            time.monotonic() - started,
            6,
        ),
    )


# ==========================================
# 5. Public URL Scanner Entry Point
# ==========================================

def scan_tls_pqc(
    raw_url: str,
    *,
    budget: ScanBudget | None = None,
    preferred_family: str = "IPv4",
    binary=None,
    ca_bundle=None,
    resolver=None,
    include_hybrid: bool = True,
    include_standalone: bool = True,
) -> PQCScanReport:

    if budget is None:

        budget = ScanBudget()

    validate_scanner_options(
        budget,
        include_hybrid,
        include_standalone,
    )

    destination = prepare_destination(
        raw_url,
        preferred_family=preferred_family,
        resolver=resolver,
    )

    return scan_pinned_pqc(
        destination,
        budget=budget,
        binary=binary,
        ca_bundle=ca_bundle,
        include_hybrid=include_hybrid,
        include_standalone=include_standalone,
    )
