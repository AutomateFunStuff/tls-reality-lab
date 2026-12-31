import {
  describe,
  it,
  expect,
} from "vitest";

import {
  getDefaultPQCScenario,
  getPQCScenario,
} from "../data/pqcScenarios";

import {
  assessPQCServerAuthentication,
} from "../services/pqcHandshakeAuthenticationEngine";

import {
  assessPQCServerCertificateChain,
} from "../services/pqcCertificateChainEngine";

import {
  classifyQuantumConfidentiality,
  classifyQuantumAuthentication,
  assessQuantumConfidentiality,
  assessQuantumAuthentication,
  assessPQCQuantumExposure,
} from "../services/pqcQuantumExposureEngine";


// ==========================================
// 1. Confidentiality Classification - 5 tests
// ==========================================

describe("Quantum Confidentiality Classification", () => {

  it.each([

    ["CLASSICAL_ONLY", "POTENTIAL_EXPOSURE"],

    ["HYBRID_READY", "CONDITIONALLY_MITIGATED_BY_HYBRID"],

    ["POST_QUANTUM_READY", "CONDITIONALLY_MITIGATED_BY_PQC"],

    ["PARTIALLY_READY", "UNKNOWN"],

    ["UNKNOWN", "UNKNOWN"],

  ] as const)(

    "%s produces %s",

    (readiness, expected) => {

      expect(
        classifyQuantumConfidentiality(readiness)
      ).toBe(expected);

    }

  );

});


// ==========================================
// 2. Scenario Integration - 12 tests
// ==========================================

describe("Quantum Exposure Scenario Integration", () => {

  it.each([

    ["pqc-01-classical-rsa", "POTENTIAL_EXPOSURE"],

    ["pqc-02-classical-ecdsa", "POTENTIAL_EXPOSURE"],

    ["pqc-03-hybrid-rsa", "CONDITIONALLY_MITIGATED_BY_HYBRID"],

    ["pqc-04-hybrid-ecdsa", "CONDITIONALLY_MITIGATED_BY_HYBRID"],

    ["pqc-05-hybrid-mixed-pki", "CONDITIONALLY_MITIGATED_BY_HYBRID"],

    ["pqc-06-hybrid-pqc-pki", "CONDITIONALLY_MITIGATED_BY_HYBRID"],

    ["pqc-07-pure-pqc", "UNKNOWN"],

    ["pqc-08-hybrid-classical-mtls", "CONDITIONALLY_MITIGATED_BY_HYBRID"],

    ["pqc-09-hybrid-pqc-mtls", "CONDITIONALLY_MITIGATED_BY_HYBRID"],

    ["pqc-10-classical-fallback", "POTENTIAL_EXPOSURE"],

    ["pqc-11-incomplete-metadata", "UNKNOWN"],

    ["pqc-12-contradictory-metadata", "UNKNOWN"],

  ])(

    "%s produces %s",

    (id, expected) => {

      const scenario = getPQCScenario(id)!;

      expect(
        assessPQCQuantumExposure(scenario)
          .confidentiality.exposure
      ).toBe(expected);

    }

  );

});


// ==========================================
// 3. Authentication Exposure - 8 tests
// ==========================================

describe("Quantum Authentication Exposure", () => {

  it("recognizes classical RSA dependencies", () => {

    const result = assessQuantumAuthentication(
      getDefaultPQCScenario(),
      "SERVER"
    );

    expect(result.exposure)
      .toBe("CLASSICAL_DEPENDENCY");

  });

  it("recognizes classical ECDSA dependencies", () => {

    const scenario =
      getPQCScenario("pqc-04-hybrid-ecdsa")!;

    expect(
      assessQuantumAuthentication(
        scenario,
        "SERVER"
      ).exposure
    ).toBe("CLASSICAL_DEPENDENCY");

  });

  it("recognizes mixed PKI dependencies", () => {

    const scenario =
      getPQCScenario("pqc-05-hybrid-mixed-pki")!;

    expect(
      assessQuantumAuthentication(
        scenario,
        "SERVER"
      ).exposure
    ).toBe("MIXED_DEPENDENCY");

  });

  it("does not overstate unverified PQC authentication", () => {

    const scenario =
      getPQCScenario("pqc-06-hybrid-pqc-pki")!;

    expect(
      assessQuantumAuthentication(
        scenario,
        "SERVER"
      ).exposure
    ).toBe("UNKNOWN");

  });

  it("preserves reported PQC dependencies", () => {

    const scenario =
      getPQCScenario("pqc-06-hybrid-pqc-pki")!;

    const result = assessQuantumAuthentication(
      scenario,
      "SERVER"
    );

    expect(result.reportedPostQuantumDependency)
      .toBe(true);

    expect(result.reportedClassicalDependency)
      .toBe(false);

  });

  it("recognizes both dependency types in mixed PKI", () => {

    const scenario =
      getPQCScenario("pqc-05-hybrid-mixed-pki")!;

    const result = assessQuantumAuthentication(
      scenario,
      "SERVER"
    );

    expect(result.reportedClassicalDependency)
      .toBe(true);

    expect(result.reportedPostQuantumDependency)
      .toBe(true);

  });

  it("preserves missing authentication metadata", () => {

    const scenario =
      getPQCScenario("pqc-11-incomplete-metadata")!;

    expect(
      assessQuantumAuthentication(
        scenario,
        "SERVER"
      ).exposure
    ).toBe("UNKNOWN");

  });

  it("does not validate failed certificate trust", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverAuthentication.trustValidated =
      false;

    expect(
      assessQuantumAuthentication(
        scenario,
        "SERVER"
      ).exposure
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 4. Client Authentication - 4 tests
// ==========================================

describe("Client Quantum Authentication", () => {

  it("marks ordinary TLS as not applicable", () => {

    expect(
      assessQuantumAuthentication(
        getDefaultPQCScenario(),
        "CLIENT"
      ).exposure
    ).toBe("NOT_APPLICABLE");

  });

  it("recognizes classical mTLS dependencies", () => {

    const scenario =
      getPQCScenario(
        "pqc-08-hybrid-classical-mtls"
      )!;

    expect(
      assessQuantumAuthentication(
        scenario,
        "CLIENT"
      ).exposure
    ).toBe("CLASSICAL_DEPENDENCY");

  });

  it("preserves unverified PQC client authentication", () => {

    const scenario =
      getPQCScenario("pqc-09-hybrid-pqc-mtls")!;

    expect(
      assessQuantumAuthentication(
        scenario,
        "CLIENT"
      ).exposure
    ).toBe("UNKNOWN");

  });

  it("preserves missing required client authentication", () => {

    const scenario = getDefaultPQCScenario();

    scenario.clientAuthenticationPolicy =
      "REQUIRED";

    expect(
      assessQuantumAuthentication(
        scenario,
        "CLIENT"
      ).exposure
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 5. Independent Security Dimensions - 5 tests
// ==========================================

describe("Independent Quantum Security Dimensions", () => {

  it("does not equate hybrid TLS with PQC authentication", () => {

    const result = assessPQCQuantumExposure(
      getDefaultPQCScenario()
    );

    expect(result.confidentiality.exposure)
      .toBe("CONDITIONALLY_MITIGATED_BY_HYBRID");

    expect(result.serverAuthentication.exposure)
      .toBe("CLASSICAL_DEPENDENCY");

  });

  it("does not equate PQC certificates with PQC key establishment", () => {

    const scenario =
      getPQCScenario("pqc-06-hybrid-pqc-pki")!;

    scenario.negotiation.selectedGroup =
      "X25519";

    scenario.clientCapabilities.supportedGroups =
      ["X25519"];

    scenario.serverCapabilities.supportedGroups =
      ["X25519"];

    const result =
      assessPQCQuantumExposure(scenario);

    expect(result.confidentiality.exposure)
      .toBe("POTENTIAL_EXPOSURE");

    expect(
      result.serverAuthentication
        .certificateChainReadiness
    ).toBe("POST_QUANTUM_READY");

  });

  it("reports classical selection warning independently", () => {

    const scenario =
      getPQCScenario(
        "pqc-10-classical-fallback"
      )!;

    const result =
      assessQuantumConfidentiality(scenario);

    expect(result.classicalSelectionWarning)
      .toBe(true);

    expect(result.exposure)
      .toBe("POTENTIAL_EXPOSURE");

  });

  it("preserves independent confidentiality metadata when trust fails", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverAuthentication.trustValidated =
      false;

    const result =
      assessPQCQuantumExposure(scenario);

    expect(result.confidentiality.exposure)
      .toBe("CONDITIONALLY_MITIGATED_BY_HYBRID");

    expect(result.serverAuthentication.exposure)
      .toBe("UNKNOWN");

  });

  it("does not classify unsuccessful handshakes as mitigated", () => {

    const scenario = getDefaultPQCScenario();

    scenario.negotiation.handshakeCompleted =
      false;

    expect(
      assessQuantumConfidentiality(scenario)
        .exposure
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 6. Classification Guardrails - 4 tests
// ==========================================

describe("Quantum Classification Guardrails", () => {

  it("requires both PQC authentication and chain readiness", () => {

    const scenario =
      getPQCScenario("pqc-06-hybrid-pqc-pki")!;

    const authentication =
      assessPQCServerAuthentication(scenario);

    const chain =
      assessPQCServerCertificateChain(scenario);

    authentication.readiness =
      "POST_QUANTUM_READY";

    authentication.findings =
      authentication.findings.map(item => ({
        ...item,
        status: "PASS",
      }));

    expect(
      classifyQuantumAuthentication(
        authentication,
        chain
      )
    ).toBe("CONDITIONALLY_PQC_READY");

  });

  it("rejects contradictory authentication findings", () => {

    const scenario = getDefaultPQCScenario();

    const authentication =
      assessPQCServerAuthentication(scenario);

    const chain =
      assessPQCServerCertificateChain(scenario);

    authentication.findings[0].status =
      "FAIL";

    expect(
      classifyQuantumAuthentication(
        authentication,
        chain
      )
    ).toBe("UNKNOWN");

  });

  it("rejects mismatched endpoint assessments", () => {

    const scenario = getDefaultPQCScenario();

    const authentication =
      assessPQCServerAuthentication(scenario);

    const chain =
      assessPQCServerCertificateChain(scenario);

    chain.endpoint = "CLIENT";

    expect(
      classifyQuantumAuthentication(
        authentication,
        chain
      )
    ).toBe("UNKNOWN");

  });

  it("rejects inconsistent not-applicable results", () => {

    const scenario = getDefaultPQCScenario();

    const authentication =
      assessPQCServerAuthentication(scenario);

    const chain =
      assessPQCServerCertificateChain(scenario);

    authentication.readiness =
      "NOT_APPLICABLE";

    expect(
      classifyQuantumAuthentication(
        authentication,
        chain
      )
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 7. Safety and Isolation - 2 tests
// ==========================================

describe("Quantum Exposure Assessment Safety", () => {

  it("does not mutate input metadata", () => {

    const scenario =
      getPQCScenario("pqc-09-hybrid-pqc-mtls")!;

    const original =
      structuredClone(scenario);

    assessPQCQuantumExposure(scenario);

    expect(scenario).toEqual(original);

  });

  it("produces deterministic assessment results", () => {

    const scenario = getDefaultPQCScenario();

    expect(
      assessPQCQuantumExposure(scenario)
    ).toEqual(
      assessPQCQuantumExposure(scenario)
    );

  });

});
