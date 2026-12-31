import {
  describe,
  it,
  expect,
} from "vitest";

import type {
  PQCReadinessDimensions,
} from "../types/pqcIntelligence";

import {
  getDefaultPQCScenario,
  getPQCScenario,
  getPQCScenarios,
} from "../data/pqcScenarios";

import {
  determineOverallPQCReadiness,
  summarizePQCFindings,
  assessPQCCrossConsistency,
  assessDetailedPQC,
  assessPQC,
} from "../services/pqcAssessmentEngine";


function classicalDimensions():
  PQCReadinessDimensions {

  return {

    keyEstablishment:
      "CLASSICAL_ONLY",

    serverHandshakeAuthentication:
      "CLASSICAL_ONLY",

    serverCertificateChain:
      "CLASSICAL_ONLY",

    clientHandshakeAuthentication:
      "NOT_APPLICABLE",

    clientCertificateChain:
      "NOT_APPLICABLE",

  };

}


// ==========================================
// 1. Overall Readiness - 10 tests
// ==========================================

describe("Overall PQC Readiness", () => {

  it("classifies validated classical TLS", () => {

    expect(
      determineOverallPQCReadiness(
        classicalDimensions()
      )
    ).toBe("CLASSICAL_ONLY");

  });

  it("classifies hybrid TLS with classical authentication as partial", () => {

    const dimensions =
      classicalDimensions();

    dimensions.keyEstablishment =
      "HYBRID_READY";

    expect(
      determineOverallPQCReadiness(dimensions)
    ).toBe("PARTIALLY_READY");

  });

  it("classifies hybrid TLS with PQC authentication", () => {

    const dimensions =
      classicalDimensions();

    dimensions.keyEstablishment =
      "HYBRID_READY";

    dimensions.serverHandshakeAuthentication =
      "POST_QUANTUM_READY";

    dimensions.serverCertificateChain =
      "POST_QUANTUM_READY";

    expect(
      determineOverallPQCReadiness(dimensions)
    ).toBe("HYBRID_READY");

  });

  it("classifies complete PQC readiness", () => {

    const dimensions =
      classicalDimensions();

    dimensions.keyEstablishment =
      "POST_QUANTUM_READY";

    dimensions.serverHandshakeAuthentication =
      "POST_QUANTUM_READY";

    dimensions.serverCertificateChain =
      "POST_QUANTUM_READY";

    expect(
      determineOverallPQCReadiness(dimensions)
    ).toBe("POST_QUANTUM_READY");

  });

  it("classifies classical key establishment with PQC authentication as partial", () => {

    const dimensions =
      classicalDimensions();

    dimensions.serverHandshakeAuthentication =
      "POST_QUANTUM_READY";

    dimensions.serverCertificateChain =
      "POST_QUANTUM_READY";

    expect(
      determineOverallPQCReadiness(dimensions)
    ).toBe("PARTIALLY_READY");

  });

  it("preserves unknown key establishment", () => {

    const dimensions =
      classicalDimensions();

    dimensions.keyEstablishment =
      "UNKNOWN";

    expect(
      determineOverallPQCReadiness(dimensions)
    ).toBe("UNKNOWN");

  });

  it("preserves unknown server authentication", () => {

    const dimensions =
      classicalDimensions();

    dimensions.serverHandshakeAuthentication =
      "UNKNOWN";

    expect(
      determineOverallPQCReadiness(dimensions)
    ).toBe("UNKNOWN");

  });

  it("preserves unknown certificate chain", () => {

    const dimensions =
      classicalDimensions();

    dimensions.serverCertificateChain =
      "UNKNOWN";

    expect(
      determineOverallPQCReadiness(dimensions)
    ).toBe("UNKNOWN");

  });

  it("rejects inconsistent client applicability", () => {

    const dimensions =
      classicalDimensions();

    dimensions.clientHandshakeAuthentication =
      "CLASSICAL_ONLY";

    expect(
      determineOverallPQCReadiness(dimensions)
    ).toBe("UNKNOWN");

  });

  it("preserves unknown required client readiness", () => {

    const dimensions =
      classicalDimensions();

    dimensions.clientHandshakeAuthentication =
      "UNKNOWN";

    dimensions.clientCertificateChain =
      "CLASSICAL_ONLY";

    expect(
      determineOverallPQCReadiness(dimensions)
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 2. Scenario Integration - 12 tests
// ==========================================

describe("Consolidated PQC Scenarios", () => {

  it.each([

    ["pqc-01-classical-rsa", "UNKNOWN"],

    ["pqc-02-classical-ecdsa", "CLASSICAL_ONLY"],

    ["pqc-03-hybrid-rsa", "UNKNOWN"],

    ["pqc-04-hybrid-ecdsa", "PARTIALLY_READY"],

    ["pqc-05-hybrid-mixed-pki", "UNKNOWN"],

    ["pqc-06-hybrid-pqc-pki", "UNKNOWN"],

    ["pqc-07-pure-pqc", "UNKNOWN"],

    ["pqc-08-hybrid-classical-mtls", "UNKNOWN"],

    ["pqc-09-hybrid-pqc-mtls", "UNKNOWN"],

    ["pqc-10-classical-fallback", "UNKNOWN"],

    ["pqc-11-incomplete-metadata", "UNKNOWN"],

    ["pqc-12-contradictory-metadata", "UNKNOWN"],

  ])(

    "%s produces overall readiness %s",

    (id, expected) => {

      const scenario = getPQCScenario(id)!;

      expect(
        assessPQC(scenario).overallReadiness
      ).toBe(expected);

    }

  );

});


// ==========================================
// 3. Cross-Assessment Checks - 6 tests
// ==========================================

describe("PQC Cross-Assessment Consistency", () => {

  it("accepts consistent default metadata", () => {

    expect(
      assessPQCCrossConsistency(
        getDefaultPQCScenario()
      )
    ).toHaveLength(0);

  });

  it("detects failed server trust with reported completion", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverAuthentication.trustValidated =
      false;

    expect(
      assessPQCCrossConsistency(scenario)
        .map(item => item.id)
    ).toContain(
      "pqc-cross-server-validation"
    );

  });

  it("detects failed server identity validation", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverAuthentication.identityValidated =
      false;

    expect(
      assessPQCCrossConsistency(scenario)
        .map(item => item.id)
    ).toContain(
      "pqc-cross-server-validation"
    );

  });

  it("detects missing required client authentication", () => {

    const scenario = getDefaultPQCScenario();

    scenario.clientAuthenticationPolicy =
      "REQUIRED";

    expect(
      assessPQCCrossConsistency(scenario)
        .map(item => item.id)
    ).toContain(
      "pqc-cross-required-client-authentication"
    );

  });

  it("detects failed client trust validation", () => {

    const scenario =
      getPQCScenario(
        "pqc-08-hybrid-classical-mtls"
      )!;

    scenario.clientAuthentication!
      .trustValidated = false;

    expect(
      assessPQCCrossConsistency(scenario)
        .map(item => item.id)
    ).toContain(
      "pqc-cross-client-validation"
    );

  });

  it("does not treat unknown completion as successful completion", () => {

    const scenario = getDefaultPQCScenario();

    scenario.negotiation.handshakeCompleted =
      null;

    scenario.serverAuthentication.trustValidated =
      false;

    expect(
      assessPQCCrossConsistency(scenario)
    ).toHaveLength(0);

  });

});


// ==========================================
// 4. Summary Integrity - 5 tests
// ==========================================

describe("PQC Assessment Summary", () => {

  it("counts all findings", () => {

    const result = assessPQC(
      getDefaultPQCScenario()
    );

    expect(result.summary.totalFindings)
      .toBe(result.findings.length);

  });

  it("accounts for every finding status", () => {

    const result = assessPQC(
      getDefaultPQCScenario()
    );

    const summary = result.summary;

    expect(

      summary.passed +

      summary.warnings +

      summary.failed +

      summary.unknown +

      summary.notApplicable

    ).toBe(summary.totalFindings);

  });

  it("counts migration recommendations", () => {

    const result = assessPQC(
      getDefaultPQCScenario()
    );

    expect(result.summary.totalRecommendations)
      .toBe(result.recommendations.length);

  });

  it("supports an empty finding summary", () => {

    expect(
      summarizePQCFindings([])
    ).toEqual({

      totalFindings: 0,

      passed: 0,

      warnings: 0,

      failed: 0,

      unknown: 0,

      notApplicable: 0,

      totalRecommendations: 0,

    });

  });

  it("preserves unique finding identifiers", () => {

    for (const scenario of getPQCScenarios()) {

      const result = assessPQC(scenario);

      expect(

        new Set(
          result.findings.map(item => item.id)
        ).size

      ).toBe(result.findings.length);

    }

  });

});


// ==========================================
// 5. Exposure Guardrails - 4 tests
// ==========================================

describe("Consolidated Quantum Exposure", () => {

  it("preserves classical confidentiality exposure", () => {

    const result = assessPQC(
      getPQCScenario(
        "pqc-01-classical-rsa"
      )!
    );

    expect(result.quantumExposure.status)
      .toBe("POTENTIAL_EXPOSURE");

  });

  it("preserves conditional hybrid mitigation", () => {

    const result = assessPQC(
      getDefaultPQCScenario()
    );

    expect(result.quantumExposure.status)
      .toBe("MITIGATED_BY_HYBRID");

    expect(result.quantumExposure.confidence)
      .toBe("MEDIUM");

  });

  it("blocks consolidated mitigation on failed trust", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverAuthentication.trustValidated =
      false;

    const result = assessPQC(scenario);

    expect(result.overallReadiness)
      .toBe("UNKNOWN");

    expect(result.quantumExposure.status)
      .toBe("UNKNOWN");

  });

  it("prioritizes failed assessment remediation", () => {

    const scenario = getDefaultPQCScenario();

    scenario.clientAuthenticationPolicy =
      "REQUIRED";

    const result = assessPQC(scenario);

    expect(
      result.recommendations.map(item => item.id)
    ).toEqual([
      "resolve-assessment-failures",
    ]);

  });

});


// ==========================================
// 6. Safety and Isolation - 3 tests
// ==========================================

describe("Consolidated Assessment Safety", () => {

  it("does not mutate scenario metadata", () => {

    const scenario =
      getPQCScenario(
        "pqc-09-hybrid-pqc-mtls"
      )!;

    const original =
      structuredClone(scenario);

    assessDetailedPQC(scenario);

    expect(scenario).toEqual(original);

  });

  it("produces deterministic assessments", () => {

    const scenario = getDefaultPQCScenario();

    expect(
      assessPQC(scenario)
    ).toEqual(
      assessPQC(scenario)
    );

  });

  it("preserves simulation source and detailed results", () => {

    const result = assessDetailedPQC(
      getDefaultPQCScenario()
    );

    expect(result.assessment.source)
      .toBe("SIMULATED");

    expect(
      result.keyEstablishment.readiness
    ).toBe(
      result.assessment.readiness.keyEstablishment
    );

    expect(
      result.serverCertificateChain.readiness
    ).toBe(
      result.assessment.readiness.serverCertificateChain
    );

  });

});
