import time

from dataclasses import dataclass

from app.security.destination_pinning import (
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

from app.services.tls_group_policy import (
    APPROVED_CLASSICAL_GROUPS,
)

from app.services.tls_probe_executor import (
    TLSProtocol,
)

from app.services.tls_group_executor import (
    execute_group_probe,
)

from app.services.tls_group_intelligence import (
    GroupNegotiationFinding,
    GroupNegotiationOutcome,
    normalize_group_name,
    assess_group_probe,
    make_untested_group_finding,
)


class GroupScannerError(ValueError):
    pass


MAX_GROUP_CANDIDATES = 7


# ==========================================
# 1. Unified Group Report
# ==========================================

@dataclass(frozen=True, slots=True)
class TLSGroupScanReport:

    hostname: str

    ip_address: str

    address_family: str

    port: int

    local_group_count: int

    approved_groups: tuple[str, ...]

    unavailable_groups: tuple[str, ...]

    findings: tuple[GroupNegotiationFinding, ...]

    duration_seconds: float

    source: str = "LIVE_TLS_PROBE"

    @property
    def approved_candidates(self):

        return len(self.approved_groups)

    @property
    def tested_candidates(self):

        return sum(
            finding.outcome
            is not GroupNegotiationOutcome.NOT_TESTED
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
            100
            * self.tested_candidates
            / self.approved_candidates,
            2,
        )

    @property
    def coverage_status(self):

        if self.tested_candidates == 0:

            return "NOT_TESTED"

        if (
            self.tested_candidates
            == self.approved_candidates
        ):

            return "COMPLETE"

        return "PARTIAL"

    @property
    def negotiated_groups(self):

        return tuple(
            finding.negotiated_group
            for finding in self.findings
            if finding.negotiation_confirmed
        )

    @property
    def negotiated_ecdhe_groups(self):

        return tuple(
            finding.negotiated_group
            for finding in self.findings
            if finding.negotiation_confirmed
            and finding.requested_family == "ECDHE"
        )

    @property
    def negotiated_ffdhe_groups(self):

        return tuple(
            finding.negotiated_group
            for finding in self.findings
            if finding.negotiation_confirmed
            and finding.requested_family == "FFDHE"
        )

    def to_dict(self):

        return {
            "source": self.source,

            "coverage_status": (
                self.coverage_status
            ),

            "destination": {
                "hostname": self.hostname,
                "ip_address": self.ip_address,
                "address_family": (
                    self.address_family
                ),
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

                "negotiated_groups": list(
                    self.negotiated_groups
                ),

                "negotiated_ecdhe_groups": list(
                    self.negotiated_ecdhe_groups
                ),

                "negotiated_ffdhe_groups": list(
                    self.negotiated_ffdhe_groups
                ),

                "classical_negotiation_observed": (
                    self.negotiated_candidates > 0
                ),

                "pqc_readiness": "NOT_ASSESSED",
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
                "Results apply to the selected IP and SNI.",
                "Only approved classical TLS 1.3 groups are assessed.",
                "Failed negotiation does not prove lack of support.",
                "Coverage does not establish endpoint security.",
                "Locally unavailable groups cannot be tested.",
                "Group strength does not describe the entire TLS connection.",
                "PQC readiness requires separate assessment.",
                "Results represent observations at scan time.",
            ],
        }


# ==========================================
# 2. Shared Budget Admission
# ==========================================

def wait_for_group_probe(
    budget: ScanBudget,
):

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

    if delay > 0:

        if delay >= snapshot.remaining_seconds:

            raise ScanBudgetExhausted(
                BudgetReason.DEADLINE_EXCEEDED
            )

        time.sleep(delay)


# ==========================================
# 3. Unified Classical Group Scanner
# ==========================================

def scan_tls_groups(
    raw_url: str,
    *,
    budget: ScanBudget | None = None,
    preferred_family: str = "IPv4",
    binary: str | None = None,
    ca_bundle: str | None = None,
    resolver=None,
) -> TLSGroupScanReport:

    if budget is None:

        budget = ScanBudget()

    if not isinstance(budget, ScanBudget):

        raise GroupScannerError(
            "A valid scan budget is required."
        )

    started = time.monotonic()

    destination = prepare_destination(
        raw_url,
        preferred_family=preferred_family,
        resolver=resolver,
    )

    inventory = detect_openssl_groups(
        binary=binary,
    )

    available_names = {
        normalize_group_name(group.name)
        for group in inventory.tls_groups
    }

    approved = tuple(
        group.name
        for group in APPROVED_CLASSICAL_GROUPS
    )[:MAX_GROUP_CANDIDATES]

    unavailable = tuple(
        name
        for name in approved
        if name not in available_names
    )

    findings = []

    for group_name in approved:

        if group_name in unavailable:

            continue

        try:

            wait_for_group_probe(budget)

            probe = execute_group_probe(
                destination,
                TLSProtocol.TLS13,
                group_name,
                budget=budget,
                binary=binary,
                ca_bundle=ca_bundle,
            )

        except ScanBudgetExhausted as error:

            findings.append(
                make_untested_group_finding(
                    group_name,
                    error.reason,
                )
            )

            continue

        finding = assess_group_probe(
            group_name,
            probe,
        )

        del probe

        findings.append(finding)

    return TLSGroupScanReport(
        hostname=destination.hostname,
        ip_address=destination.ip_address,
        address_family=destination.address_family,
        port=destination.port,
        local_group_count=len(
            inventory.tls_groups
        ),
        approved_groups=approved,
        unavailable_groups=unavailable,
        findings=tuple(findings),
        duration_seconds=(
            time.monotonic() - started
        ),
    )
