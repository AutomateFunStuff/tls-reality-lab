import { describe, it, expect } from "vitest";

import {
  assessFailure,
  correlateFailureStage,
  deduplicateRootCauses,
  validateFailureAlert,
  rankRootCauses,
  summarizeFailureFindings,
} from "../services/failureAssessmentEngine";

import {
  getFailureScenarios,
  getFailureScenario,
  getDefaultFailureScenario,
} from "../data/failureScenarios";

import {
  assessCapabilityFailures,
} from "../services/failureCapabilityEngine";


const scenarios = getFailureScenarios();

const baselineCause = () =>
  assessCapabilityFailures(
    getDefaultFailureScenario()
  )[0];


// ==========================================
// 1. Scenario Assessment - 12 tests
// ==========================================

describe("Registered Failure Scenarios", () => {

  it.each(scenarios)(
    "assesses $id",
    scenario => {

      const result = assessFailure(scenario);

      expect(result.scenarioId)
        .toBe(scenario.id);

      expect(result.source)
        .toBe("SIMULATED");

      if (
        scenario.id === "failure-unexpected-message"
      ) {

        expect(result.status)
          .toBe("POSSIBLE_ROOT_CAUSE");

        expect(result.primaryRootCauseId)
          .toBeNull();

      } else {

        expect(result.status)
          .toBe("ROOT_CAUSE_IDENTIFIED");

        expect(result.primaryRootCauseId)
          .not.toBeNull();

      }

    }
  );

});


// ==========================================
// 2. Scenario Integrity - 12 tests
// ==========================================

describe("Assessment Integrity", () => {

  it.each(scenarios)(
    "preserves integrity for $id",
    scenario => {

      const original = structuredClone(scenario);

      const first = assessFailure(scenario);

      const second = assessFailure(scenario);

      expect(first).toEqual(second);

      expect(scenario).toEqual(original);

      expect(
        new Set(
          first.rootCauses.map(item => item.id)
        ).size
      ).toBe(first.rootCauses.length);

      const summary = first.summary;

      expect(
        summary.supportedRootCauses +
        summary.possibleRootCauses +
        summary.insufficientEvidence +
        summary.contradictedRootCauses
      ).toBe(summary.totalRootCauses);

      expect(summary.totalRootCauses)
        .toBe(first.rootCauses.length);

      expect(first.remediations).toEqual([]);

      expect(summary.totalRemediations).toBe(0);

      if (first.primaryRootCauseId !== null) {

        expect(
          first.rootCauses.find(
            item =>
              item.id === first.primaryRootCauseId
          )?.status
        ).toBe("SUPPORTED_BY_METADATA");

      }

    }
  );

});


// ==========================================
// 3. Primary Root Cause - 10 tests
// ==========================================

describe("Primary Root Cause Selection", () => {

  it.each([

    ["failure-protocol-version",
      "protocol-version-mismatch"],

    ["failure-cipher-suite",
      "cipher-suite-mismatch"],

    ["failure-key-exchange-group",
      "key-exchange-group-mismatch"],

    ["failure-key-share",
      "key-share-inconsistency"],

    ["failure-signature-algorithm",
      "signature-algorithm-mismatch"],

    ["failure-expired-server-certificate",
      "server-certificate-expired"],

    ["failure-untrusted-server-certificate",
      "server-certificate-untrusted"],

    ["failure-missing-client-certificate",
      "required-client-certificate-missing"],

    ["failure-untrusted-client-certificate",
      "client-certificate-untrusted"],

    ["failure-alpn",
      "alpn-mismatch"],

  ])(
    "%s selects %s",
    (scenarioId, causeId) => {

      expect(
        assessFailure(
          getFailureScenario(scenarioId)!
        ).primaryRootCauseId
      ).toBe(causeId);

    }
  );

});


// ==========================================
// 4. Ambiguity and Uncertainty - 6 tests
// ==========================================

describe("Diagnostic Uncertainty", () => {

  it("does not select a cause from an alert alone", () => {

    const scenario = getDefaultFailureScenario();

    scenario.serverCapabilities =
      structuredClone(scenario.clientCapabilities);

    const result = assessFailure(scenario);

    expect(result.status)
      .toBe("INSUFFICIENT_EVIDENCE");

    expect(result.primaryRootCauseId)
      .toBeNull();

  });

  it("preserves unknown capability evidence", () => {

    const scenario = getDefaultFailureScenario();

    scenario.clientCapabilities.cipherSuites =
      null;

    expect(
      assessFailure(scenario).status
    ).toBe("INSUFFICIENT_EVIDENCE");

  });

  it("supports a metadata finding without an alert", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert = null;

    expect(
      assessFailure(scenario).primaryRootCauseId
    ).toBe("cipher-suite-mismatch");

  });

  it("does not select between generic alert candidates", () => {

    const scenario = getFailureScenario(
      "failure-key-exchange-group"
    )!;

    scenario.serverCapabilities.signatureAlgorithms =
      ["ed25519"];

    const result = assessFailure(scenario);

    expect(result.status)
      .toBe("POSSIBLE_ROOT_CAUSE");

    expect(result.primaryRootCauseId)
      .toBeNull();

    expect(result.summary.supportedRootCauses)
      .toBe(2);

  });

  it("prefers a uniquely corroborated certificate finding", () => {

    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    scenario.serverCertificate.trust =
      "UNTRUSTED";

    const result = assessFailure(scenario);

    expect(result.primaryRootCauseId)
      .toBe("server-certificate-expired");

    expect(result.summary.supportedRootCauses)
      .toBe(2);

  });

  it("does not treat close_notify as failure confirmation", () => {

    const scenario = getDefaultFailureScenario();

    scenario.messages = scenario.messages.filter(
      item => item.name !== "Alert"
    );

    scenario.alert!.code = 0;

    scenario.alert!.description = "close_notify";

    scenario.alert!.level = "WARNING";

    expect(
      assessFailure(scenario).primaryRootCauseId
    ).toBeNull();

  });

});


// ==========================================
// 5. Alert Metadata Conflicts - 5 tests
// ==========================================

describe("Alert Metadata Validation", () => {

  it("accepts all baseline alert metadata", () => {

    for (const scenario of scenarios) {

      expect(
        validateFailureAlert(scenario)
      ).toEqual([]);

    }

  });

  it("detects inconsistent alert name", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert!.description = "unknown_ca";

    expect(
      validateFailureAlert(scenario).length
    ).toBeGreaterThan(0);

    expect(
      assessFailure(scenario).primaryRootCauseId
    ).toBeNull();

  });

  it("detects inconsistent alert code", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert!.code = 48;

    expect(
      validateFailureAlert(scenario).length
    ).toBeGreaterThan(0);

  });

  it("detects inconsistent alert direction", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert!.sender = "CLIENT";

    scenario.alert!.receiver = "SERVER";

    expect(
      validateFailureAlert(scenario).length
    ).toBeGreaterThan(0);

  });

  it("detects inconsistent alert visibility", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert!.visibility = "ENCRYPTED";

    expect(
      validateFailureAlert(scenario).length
    ).toBeGreaterThan(0);

  });

});


// ==========================================
// 6. Utility Functions - 5 tests
// ==========================================

describe("Assessment Utilities", () => {

  it("deduplicates identical findings", () => {

    const cause = baselineCause();

    expect(
      deduplicateRootCauses([cause, cause])
    ).toEqual([cause]);

  });

  it("preserves conflicting duplicate uncertainty", () => {

    const cause = baselineCause();

    const other = structuredClone(cause);

    other.status = "CONTRADICTED";

    expect(
      deduplicateRootCauses([cause, other])[0].status
    ).toBe("POSSIBLE");

  });

  it("ranks supported findings before possible findings", () => {

    const cause = baselineCause();

    const other = structuredClone(cause);

    other.id = "possible-finding";

    other.status = "POSSIBLE";

    expect(
      rankRootCauses([other, cause])[0].id
    ).toBe(cause.id);

  });

  it("preserves unknown failure stage uncertainty", () => {

    expect(
      correlateFailureStage(
        "UNKNOWN",
        baselineCause()
      )
    ).toBe("INCONCLUSIVE");

  });

  it("summarizes empty findings", () => {

    expect(
      summarizeFailureFindings([])
    ).toEqual({

      totalRootCauses: 0,
      supportedRootCauses: 0,
      possibleRootCauses: 0,
      insufficientEvidence: 0,
      contradictedRootCauses: 0,
      totalRemediations: 0,

    });

  });

});
