
import { describe, expect, it } from "vitest";

import {
  certificateScenarios,
  modernECDSAScenario,
  modernRSAScenario,
  expiredCertificateScenario,
  expiringCertificateScenario,
  hostnameMismatchScenario,
  legacyCertificateScenario,
  wildcardCertificateScenario,
  untrustedCertificateScenario,
  pqcCertificateScenario,
  mtlsClientCertificateScenario,
} from "../data/certificateScenarios";

import {
  assessCertificate,
  summarizeCertificateFindings,
  determineCertificateStatus,
} from "../services/certificateIntelligenceEngine";


// ==========================================
// Baseline integration tests
// ==========================================

describe("Unified Certificate Intelligence", () => {

  it("produces 34 baseline findings", () => {

    const result =
      assessCertificate(modernECDSAScenario);

    expect(result.findings).toHaveLength(34);

  });


  it("produces the expected baseline summary", () => {

    const result =
      assessCertificate(modernECDSAScenario);

    expect(result.summary).toMatchObject({

      totalFindings: 34,

      passed: 24,

      warnings: 4,

      failed: 0,

      unknown: 4,

      notApplicable: 2,

    });

  });


  it("preserves the simulation source", () => {

    const result =
      assessCertificate(modernECDSAScenario);

    expect(result.source).toBe("SIMULATED");

  });


  it("preserves the scenario identifier", () => {

    const result =
      assessCertificate(modernECDSAScenario);

    expect(result.scenarioId)
      .toBe(modernECDSAScenario.id);

  });


  it("preserves the assessment timestamp", () => {

    const result =
      assessCertificate(modernECDSAScenario);

    expect(result.assessmentTime)
      .toBe(modernECDSAScenario.assessmentTime);

  });


  it("does not treat assumed trust as verified", () => {

    const result =
      assessCertificate(modernECDSAScenario);

    expect(result.trustStatus).toBe("ASSUMED");

    expect(result.overallStatus).toBe("UNKNOWN");

  });


  it("includes all certificate validity results", () => {

    const result =
      assessCertificate(modernECDSAScenario);

    expect(result.validity).toHaveLength(3);

  });


  it("includes hostname assessment", () => {

    const result =
      assessCertificate(modernECDSAScenario);

    expect(result.hostname.status).toBe("PASS");

  });


  it("includes PQC assessment", () => {

    const result =
      assessCertificate(modernECDSAScenario);

    expect(result.pqc.leafPublicKey)
      .toBe("CLASSICAL_ONLY");

  });

});


// ==========================================
// Scenario integration tests
// ==========================================

describe("Certificate Scenario Integration", () => {

  it("assesses the modern RSA certificate", () => {

    const result =
      assessCertificate(modernRSAScenario);

    expect(result.summary.failed).toBe(0);

  });


  it("fails an expired certificate", () => {

    const result =
      assessCertificate(expiredCertificateScenario);

    expect(result.overallStatus).toBe("FAIL");

    expect(result.validity[0].status)
      .toBe("EXPIRED");

  });


  it("warns about approaching expiration", () => {

    const result =
      assessCertificate(expiringCertificateScenario);

    expect(result.validity[0].status)
      .toBe("EXPIRING_SOON");

    expect(
      result.findings.some(
        finding =>
          finding.category === "VALIDITY" &&
          finding.status === "WARNING"
      )
    ).toBe(true);

  });


  it("fails a hostname mismatch", () => {

    const result =
      assessCertificate(hostnameMismatchScenario);

    expect(result.overallStatus).toBe("FAIL");

    expect(result.hostname.status).toBe("FAIL");

  });


  it("fails weak legacy cryptography", () => {

    const result =
      assessCertificate(legacyCertificateScenario);

    expect(result.overallStatus).toBe("FAIL");

    expect(result.summary.failed)
      .toBeGreaterThanOrEqual(2);

  });


  it("accepts the wildcard hostname match", () => {

    const result =
      assessCertificate(wildcardCertificateScenario);

    expect(result.hostname.status).toBe("PASS");

    expect(result.hostname.matchedSAN)
      .toBe("*.example.com");

  });


  it("fails reported untrusted certificates", () => {

    const result =
      assessCertificate(untrustedCertificateScenario);

    expect(result.overallStatus).toBe("FAIL");

  });


  it("preserves PQC handshake uncertainty", () => {

    const result =
      assessCertificate(pqcCertificateScenario);

    expect(result.pqc.chainAuthentication)
      .toBe("POST_QUANTUM");

    expect(result.pqc.handshakeAuthentication)
      .toBe("UNKNOWN");

    expect(result.overallStatus).toBe("UNKNOWN");

  });


  it("does not require server hostname checks for mTLS clients", () => {

    const result =
      assessCertificate(mtlsClientCertificateScenario);

    expect(result.hostname.status)
      .toBe("NOT_APPLICABLE");

    expect(result.summary.failed).toBe(0);

  });


  it("detects reported certificate revocation", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.chain[0].revocationStatus =
      "REVOKED";

    const result =
      assessCertificate(scenario);

    expect(result.overallStatus).toBe("FAIL");

  });


  it("detects an invalid intermediate CA", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.chain[1].basicConstraints = {

      isCA: false,

      pathLength: null,

    };

    expect(
      assessCertificate(scenario).overallStatus
    ).toBe("FAIL");

  });


  it("supports custom expiration thresholds", () => {

    const result =
      assessCertificate(
        modernECDSAScenario,
        90
      );

    expect(result.validity[0].status)
      .toBe("EXPIRING_SOON");

  });

});


// ==========================================
// Assessment status priority tests
// ==========================================

describe("Certificate Assessment Status Priority", () => {

  const emptySummary =
    summarizeCertificateFindings([]);


  it("prioritizes failures over unknowns", () => {

    expect(
      determineCertificateStatus({

        ...emptySummary,

        failed: 1,

        unknown: 2,

        warnings: 3,

        passed: 10,

      })
    ).toBe("FAIL");

  });


  it("prioritizes unknowns over warnings", () => {

    expect(
      determineCertificateStatus({

        ...emptySummary,

        unknown: 1,

        warnings: 3,

        passed: 10,

      })
    ).toBe("UNKNOWN");

  });


  it("prioritizes warnings over passes", () => {

    expect(
      determineCertificateStatus({

        ...emptySummary,

        warnings: 1,

        passed: 10,

      })
    ).toBe("WARNING");

  });


  it("returns PASS for passing findings", () => {

    expect(
      determineCertificateStatus({

        ...emptySummary,

        passed: 10,

        notApplicable: 2,

      })
    ).toBe("PASS");

  });


  it("returns UNKNOWN for an empty summary", () => {

    expect(
      determineCertificateStatus(emptySummary)
    ).toBe("UNKNOWN");

  });


  it("returns UNKNOWN for only non-applicable findings", () => {

    expect(
      determineCertificateStatus({

        ...emptySummary,

        notApplicable: 3,

      })
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// Integrity and regression tests
// ==========================================

describe("Certificate Intelligence Integrity", () => {

  it("assesses all ten simulated scenarios", () => {

    expect(certificateScenarios).toHaveLength(10);

    for (const scenario of certificateScenarios) {

      const result =
        assessCertificate(scenario);

      expect(result.findings.length)
        .toBeGreaterThan(0);

    }

  });


  it("produces unique finding identifiers", () => {

    for (const scenario of certificateScenarios) {

      const result =
        assessCertificate(scenario);

      const ids = new Set(
        result.findings.map(
          finding => finding.id
        )
      );

      expect(ids.size)
        .toBe(result.findings.length);

    }

  });


  it("handles duplicate certificate identifiers", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.chain[1].id =
      scenario.chain[0].id;

    const result =
      assessCertificate(scenario);

    const ids = new Set(
      result.findings.map(
        finding => finding.id
      )
    );

    expect(result.overallStatus).toBe("FAIL");

    expect(ids.size)
      .toBe(result.findings.length);

  });


  it("keeps status counters consistent", () => {

    for (const scenario of certificateScenarios) {

      const { summary } =
        assessCertificate(scenario);

      const count =

        summary.passed +

        summary.warnings +

        summary.failed +

        summary.unknown +

        summary.notApplicable;

      expect(count)
        .toBe(summary.totalFindings);

    }

  });


  it("keeps severity counters consistent", () => {

    for (const scenario of certificateScenarios) {

      const { summary } =
        assessCertificate(scenario);

      const count =

        summary.critical +

        summary.high +

        summary.medium +

        summary.low +

        summary.informational;

      expect(count)
        .toBe(summary.totalFindings);

    }

  });


  it("includes references in every finding", () => {

    for (const scenario of certificateScenarios) {

      const result =
        assessCertificate(scenario);

      expect(
        result.findings.every(
          finding =>
            finding.references.length > 0
        )
      ).toBe(true);

    }

  });


  it("handles an empty certificate chain safely", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.chain = [];

    const result =
      assessCertificate(scenario);

    expect(result.overallStatus).toBe("UNKNOWN");

    expect(result.validity).toEqual([]);

    expect(result.hostname.status).toBe("UNKNOWN");

  });


  it("does not modify the input scenario", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    const original =
      structuredClone(scenario);

    assessCertificate(scenario);

    expect(scenario).toEqual(original);

  });


  it("produces deterministic results", () => {

    const first =
      assessCertificate(modernECDSAScenario);

    const second =
      assessCertificate(modernECDSAScenario);

    expect(first).toEqual(second);

  });


  it("returns serializable assessment results", () => {

    const result =
      assessCertificate(modernECDSAScenario);

    expect(
      JSON.parse(JSON.stringify(result))
    ).toEqual(result);

  });

});
