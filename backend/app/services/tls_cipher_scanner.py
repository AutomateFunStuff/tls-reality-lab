import time

from dataclasses import dataclass

from app.security.destination_pinning import (
    PinnedDestination,
    prepare_destination,
)

from app.services.openssl_ciphers import (
    detect_openssl_ciphers,
)

from app.services.scan_budget import (
    ScanBudget,
    ScanBudgetExhausted,
)

from app.services.tls_cipher_policy import (
    APPROVED_CIPHERS,
    select_cipher_candidates,
)

from app.services.tls_cipher_executor import (
    execute_cipher_probe,
)

from app.services.tls_cipher_intelligence import (
    CipherFinding,
    CipherOutcome,
    ForwardSecrecy,
    NotTestedReason,
    assess_cipher_probe,
    build_not_tested_finding,
)


class CipherScannerError(ValueError):
    pass


# ==========================================
# 1. Immutable Cipher Scan Report
# ==========================================

@dataclass(frozen=True, slots=True)
class CipherScanReport:

    hostname: str

    ip_address: str

    address_family: str

    port: int

    local_cipher_count: int

    findings: tuple[CipherFinding, ...]

    duration_seconds: float

    source: str = "LIVE_TLS_PROBE"

    @property
    def total_candidates(self):

        return len(self.findings)

    @property
    def negotiated_count(self):

        return sum(
            finding.negotiation_confirmed
            for finding in self.findings
        )

    @property
    def not_tested_count(self):

        return sum(
            finding.outcome is CipherOutcome.NOT_TESTED
            for finding in self.findings
        )

    @property
    def tested_count(self):

        return (
            self.total_candidates
            - self.not_tested_count
        )

    @property
    def unconfirmed_count(self):

        return (
            self.tested_count
            - self.negotiated_count
        )

    @property
    def coverage_status(self):

        if self.tested_count == 0:

            return "NOT_TESTED"

        if self.not_tested_count > 0:

            return "PARTIAL"

        return "COMPLETE"

    @property
    def coverage_percent(self):

        if self.total_candidates == 0:

            return 0.0

        return round(
            self.tested_count
            / self.total_candidates
            * 100,
            2,
        )

    @property
    def static_rsa_detected(self):

        return any(
            finding.negotiation_confirmed
            and finding.forward_secrecy
            is ForwardSecrecy.NOT_PROVIDED
            for finding in self.findings
        )

    @property
    def negotiated_ciphers(self):

        return tuple(
            finding.requested_cipher
            for finding in self.findings
            if finding.negotiation_confirmed
        )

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
                "local_cipher_count":
                    self.local_cipher_count,

                "approved_candidates":
                    self.total_candidates,

                "tested_candidates":
                    self.tested_count,

                "negotiated_candidates":
                    self.negotiated_count,

                "unconfirmed_candidates":
                    self.unconfirmed_count,

                "not_tested_candidates":
                    self.not_tested_count,

                "coverage_percent":
                    self.coverage_percent,

                "static_rsa_detected":
                    self.static_rsa_detected,

                "negotiated_ciphers":
                    list(self.negotiated_ciphers),
            },

            "findings": [
                finding.to_dict()
                for finding in self.findings
            ],

            "duration_seconds":
                self.duration_seconds,

            "limitations": [
                "Results apply to the selected IP and SNI.",
                "Only approved cipher candidates are assessed.",
                "Failed negotiation does not prove lack of support.",
                "Coverage does not establish endpoint security.",
                "TLS 1.3 ciphers do not establish PQC readiness.",
                "No static RSA detection is not proof of absence.",
                "Results represent observations at scan time.",
            ],
        }


# ==========================================
# 2. Probe Admission
# ==========================================

def wait_for_probe_slot(
    budget: ScanBudget,
) -> NotTestedReason | None:

    snapshot = budget.snapshot()

    if snapshot.remaining_seconds <= 0:

        return NotTestedReason.DEADLINE_EXCEEDED

    if snapshot.active:

        return NotTestedReason.PROBE_ACTIVE

    if snapshot.remaining_probes <= 0:

        return NotTestedReason.PROBE_LIMIT_REACHED

    delay = snapshot.retry_after_seconds

    if delay >= snapshot.remaining_seconds:

        return NotTestedReason.DEADLINE_EXCEEDED

    if delay > 0:

        time.sleep(delay)

    return None


# ==========================================
# 3. Scan an Already Pinned Destination
# ==========================================

def scan_pinned_ciphers(
    destination: PinnedDestination,
    *,
    budget: ScanBudget,
    binary: str | None = None,
    ca_bundle: str | None = None,
    include_legacy: bool = True,
) -> CipherScanReport:

    if not isinstance(
        destination,
        PinnedDestination,
    ):

        raise CipherScannerError(
            "Invalid pinned destination."
        )

    if not isinstance(budget, ScanBudget):

        raise CipherScannerError(
            "Invalid scan budget."
        )

    if type(include_legacy) is not bool:

        raise CipherScannerError(
            "Invalid legacy cipher policy."
        )

    started = time.monotonic()

    inventory = detect_openssl_ciphers(
        binary=binary,
    )

    candidates = select_cipher_candidates(
        inventory,
        include_legacy=include_legacy,
    )

    selected = {
        cipher.name
        for cipher in candidates
    }

    findings = []

    for cipher in APPROVED_CIPHERS:

        # Policy exclusion takes precedence.

        if (
            not include_legacy
            and cipher.security_profile
            == "LEGACY_STATIC_RSA"
        ):

            findings.append(
                build_not_tested_finding(
                    cipher.protocol,
                    cipher.name,
                    NotTestedReason.POLICY_EXCLUDED,
                )
            )

            continue

        # Never probe a locally unavailable cipher.

        if cipher.name not in selected:

            findings.append(
                build_not_tested_finding(
                    cipher.protocol,
                    cipher.name,
                    NotTestedReason.NOT_LOCALLY_AVAILABLE,
                )
            )

            continue

        # Check remaining assessment budget.

        reason = wait_for_probe_slot(
            budget
        )

        if reason is not None:

            findings.append(
                build_not_tested_finding(
                    cipher.protocol,
                    cipher.name,
                    reason,
                )
            )

            continue

        # Execute exactly one approved cipher.

        try:

            probe = execute_cipher_probe(
                destination,
                cipher.protocol,
                cipher.name,
                budget=budget,
                binary=binary,
                ca_bundle=ca_bundle,
            )

        except ScanBudgetExhausted as error:

            findings.append(
                build_not_tested_finding(
                    cipher.protocol,
                    cipher.name,
                    NotTestedReason(
                        error.reason.value
                    ),
                )
            )

            continue

        finding = assess_cipher_probe(
            cipher.protocol,
            cipher.name,
            probe,
        )

        # Do not retain raw diagnostics in
        # the assessment report.

        del probe

        findings.append(finding)

    return CipherScanReport(
        hostname=destination.hostname,
        ip_address=destination.ip_address,
        address_family=destination.address_family,
        port=destination.port,
        local_cipher_count=inventory.total,
        findings=tuple(findings),
        duration_seconds=(
            time.monotonic() - started
        ),
    )


# ==========================================
# 4. Standalone Cipher Scanner
# ==========================================

def scan_tls_ciphers(
    raw_url: str,
    *,
    budget: ScanBudget | None = None,
    preferred_family: str = "IPv4",
    binary: str | None = None,
    ca_bundle: str | None = None,
    resolver=None,
    include_legacy: bool = True,
) -> CipherScanReport:

    if budget is None:

        budget = ScanBudget()

    if not isinstance(budget, ScanBudget):

        raise CipherScannerError(
            "Invalid scan budget."
        )

    if type(include_legacy) is not bool:

        raise CipherScannerError(
            "Invalid legacy cipher policy."
        )

    destination = prepare_destination(
        raw_url,
        preferred_family=preferred_family,
        resolver=resolver,
    )

    return scan_pinned_ciphers(
        destination,
        budget=budget,
        binary=binary,
        ca_bundle=ca_bundle,
        include_legacy=include_legacy,
    )
