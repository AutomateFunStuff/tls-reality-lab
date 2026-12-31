import { describe, it, expect } from "vitest";

import {
  generateRemediation,
  generateFailureRemediations,
  rankRemediations,
  enrichFailureAssessment,
  assessFailureWithRemediation,
} from "../services/failureRemediationEngine";

import {
  assessFailure,
} from "../services/failureAssessmentEngine";

import {
  getFailureScenarios,
  getFailureScenario,
  getDefaultFailureScenario,
} from "../data/failureScenarios";

import type {
  FailureRootCause,
} from "../types/failureIntelligence";


const scenarios = getFailureScenarios();

function baselineAssessment() {

  return assessFailure(
    getDefaultFailureScenario()
  );

}

function baselineCause(): FailureRootCause {

  const result = baselineAssessment();

  return result.rootCauses.find(
    cause => cause.id === result.primaryRootCauseId
  )!;

}


// ==========================================
// 1. Scenario Remediation - 12 tests
// ==========================================

describe("Scenario Remediation", () => {

  it.each(scenarios)(
    "generates recommendations for $id",
    scenario => {

      const result =
        assessFailureWithRemediation(scenario);

      expect(result.remediations.length)
        .toBeGreaterThan(0);

      expect(result.summary.totalRemediations)
        .toBe(result.remediations.length);

      for (const remediation of result.remediations) {

        expect(remediation.title.length)
          .toBeGreaterThan(0);

        expect(remediation.description.length)
          .toBeGreaterThan(0);

        expect(remediation.validationSteps.length)
          .toBeGreaterThan(0);

        expect(remediation.securityConsiderations.length)
          .toBeGreaterThan(0);

        expect(
          result.rootCauses.some(
            cause =>
              cause.id === remediation.rootCauseId
          )
        ).toBe(true);

      }

    }
  );

});


// ==========================================
// 2. Remediation Targets - 11 tests
// ==========================================

describe("Remediation Targets", () => {

  it.each([

    ["failure-protocol-version", "BOTH"],

    ["failure-cipher-suite", "BOTH"],

    ["failure-key-exchange-group", "BOTH"],

    ["failure-key-share", "BOTH"],

    ["failure-signature-algorithm", "BOTH"],

    ["failure-expired-server-certificate", "SERVER"],

    ["failure-untrusted-server-certificate", "BOTH"],

    ["failure-missing-client-certificate", "CLIENT"],

    ["failure-untrusted-client-certificate", "BOTH"],

    ["failure-alpn", "BOTH"],

    ["failure-hostname-mismatch", "SERVER"],

  ])(
    "%s targets %s",
    (scenarioId, target) => {

      const result =
        assessFailureWithRemediation(
          getFailureScenario(scenarioId)!
        );

      const recommendation =
        result.remediations.find(
          item =>
            item.rootCauseId === result.primaryRootCauseId
        );

      expect(recommendation?.target)
        .toBe(target);

    }
  );

});


// ==========================================
// 3. Uncertainty Handling - 8 tests
// ==========================================

describe("Uncertainty Handling", () => {

  it("generates corrective action for supported cause", () => {

    expect(
      generateRemediation(baselineCause())?.id
    ).toBe("remediate-cipher-suite-mismatch");

  });

  it("generates investigation for possible cause", () => {

    const cause = baselineCause();

    cause.status = "POSSIBLE";

    expect(
      generateRemediation(cause)?.priority
    ).toBe("INFORMATIONAL");

  });

  it("ignores contradicted causes", () => {

    const cause = baselineCause();

    cause.status = "CONTRADICTED";

    expect(generateRemediation(cause))
      .toBeNull();

  });

  it("ignores insufficient evidence", () => {

    const cause = baselineCause();

    cause.status = "INSUFFICIENT_EVIDENCE";

    expect(generateRemediation(cause))
      .toBeNull();

  });

  it("uses investigation for unknown rules", () => {

    const cause = baselineCause();

    cause.id = "unknown-diagnostic-rule";

    expect(
      generateRemediation(cause)?.priority
    ).toBe("INFORMATIONAL");

  });

  it("does not recommend direct changes for ambiguous assessment", () => {

    const assessment = baselineAssessment();

    assessment.status = "POSSIBLE_ROOT_CAUSE";

    assessment.primaryRootCauseId = null;

    const result =
      generateFailureRemediations(assessment);

    expect(result.length)
      .toBeGreaterThan(0);

    expect(
      result.every(
        item => item.priority === "INFORMATIONAL"
      )
    ).toBe(true);

  });

  it("investigates unexpected handshake messages", () => {

    const result =
      assessFailureWithRemediation(
        getFailureScenario(
          "failure-unexpected-message"
        )!
      );

    expect(
      result.remediations.every(
        item => item.priority === "INFORMATIONAL"
      )
    ).toBe(true);

  });

  it("returns no recommendations for empty findings", () => {

    const assessment = baselineAssessment();

    assessment.rootCauses = [];

    expect(
      generateFailureRemediations(assessment)
    ).toEqual([]);

  });

});


// ==========================================
// 4. Security Guardrails - 6 tests
// ==========================================

describe("Security Guardrails", () => {

  it("preserves modern TLS version requirements", () => {

    const result =
      assessFailureWithRemediation(
        getFailureScenario(
          "failure-protocol-version"
        )!
      );

    expect(
      result.remediations[0]
        .securityConsiderations.join(" ")
    ).toContain("deprecated TLS versions");

  });

  it("preserves secure cipher policy", () => {

    const result =
      assessFailureWithRemediation(
        getDefaultFailureScenario()
      );

    expect(
      result.remediations[0]
        .securityConsiderations.join(" ")
    ).toContain("insecure cipher suites");

  });

  it("preserves certificate verification", () => {

    const result =
      assessFailureWithRemediation(
        getFailureScenario(
          "failure-untrusted-server-certificate"
        )!
      );

    expect(
      result.remediations[0]
        .securityConsiderations.join(" ")
    ).toContain(
      "Do not disable certificate verification"
    );

  });

  it("preserves mandatory mutual TLS", () => {

    const result =
      assessFailureWithRemediation(
        getFailureScenario(
          "failure-missing-client-certificate"
        )!
      );

    expect(
      result.remediations[0]
        .securityConsiderations.join(" ")
    ).toContain(
      "Do not disable mandatory mutual TLS"
    );

  });

  it("preserves hostname verification", () => {

    const result =
      assessFailureWithRemediation(
        getFailureScenario(
          "failure-hostname-mismatch"
        )!
      );

    expect(
      result.remediations[0]
        .securityConsiderations.join(" ")
    ).toContain(
      "Never disable hostname verification"
    );

  });

  it("preserves post-quantum policy requirements", () => {

    const result =
      assessFailureWithRemediation(
        getFailureScenario(
          "failure-key-exchange-group"
        )!
      );

    expect(
      result.remediations[0]
        .securityConsiderations.join(" ")
    ).toContain("post-quantum policies");

  });

});


// ==========================================
// 5. Integrity and Ranking - 8 tests
// ==========================================

describe("Remediation Integrity", () => {

  it("does not mutate assessment", () => {

    const assessment = baselineAssessment();

    const original = structuredClone(assessment);

    enrichFailureAssessment(assessment);

    expect(assessment).toEqual(original);

  });

  it("does not mutate scenario", () => {

    const scenario = getDefaultFailureScenario();

    const original = structuredClone(scenario);

    assessFailureWithRemediation(scenario);

    expect(scenario).toEqual(original);

  });

  it("produces deterministic results", () => {

    const scenario = getDefaultFailureScenario();

    expect(
      assessFailureWithRemediation(scenario)
    ).toEqual(
      assessFailureWithRemediation(scenario)
    );

  });

  it("isolates recommendation arrays", () => {

    const cause = baselineCause();

    const first = generateRemediation(cause)!;

    first.validationSteps.push("Modified");

    const second = generateRemediation(cause)!;

    expect(second.validationSteps)
      .not.toContain("Modified");

  });

  it("preserves diagnostic references", () => {

    const cause = baselineCause();

    expect(
      generateRemediation(cause)?.references
    ).toEqual(cause.references);

  });

  it("deduplicates recommendations", () => {

    const assessment = baselineAssessment();

    assessment.rootCauses.push(
      structuredClone(baselineCause())
    );

    const result =
      generateFailureRemediations(assessment);

    expect(
      new Set(
        result.map(item => item.rootCauseId)
      ).size
    ).toBe(result.length);

  });

  it("ranks immediate actions before high priority actions", () => {

    const high =
      generateRemediation(baselineCause())!;

    const immediate = structuredClone(high);

    immediate.id = "immediate-action";

    immediate.priority = "IMMEDIATE";

    expect(
      rankRemediations([high, immediate])[0].id
    ).toBe("immediate-action");

  });

  it("preserves original assessment summary", () => {

    const assessment = baselineAssessment();

    const result =
      enrichFailureAssessment(assessment);

    expect(result.summary).toEqual({

      ...assessment.summary,

      totalRemediations:
        result.remediations.length,

    });

  });

});


// ==========================================
// 6. Additional Certificate Rules - 3 tests
// ==========================================

describe("Additional Certificate Rules", () => {

  it("prioritizes expired client certificates", () => {

    const cause = baselineCause();

    cause.id = "client-certificate-expired";

    const result = generateRemediation(cause);

    expect(result?.target).toBe("CLIENT");

    expect(result?.priority).toBe("IMMEDIATE");

  });

  it("validates server certificate activation", () => {

    const cause = baselineCause();

    cause.id = "server-certificate-not-yet-valid";

    expect(
      generateRemediation(cause)?.title
    ).toBe(
      "Validate server certificate activation"
    );

  });

  it("validates client certificate activation", () => {

    const cause = baselineCause();

    cause.id = "client-certificate-not-yet-valid";

    expect(
      generateRemediation(cause)?.title
    ).toBe(
      "Validate client certificate activation"
    );

  });

});


// ==========================================
// 7. Workflow Integration - 2 tests
// ==========================================

describe("Workflow Integration", () => {

  it("preserves the original diagnostic findings", () => {

    const scenario = getDefaultFailureScenario();

    const original = assessFailure(scenario);

    const enriched =
      assessFailureWithRemediation(scenario);

    expect(enriched.rootCauses)
      .toEqual(original.rootCauses);

    expect(enriched.primaryRootCauseId)
      .toBe(original.primaryRootCauseId);

  });

  it("supports repeated assessment enrichment", () => {

    const first =
      assessFailureWithRemediation(
        getDefaultFailureScenario()
      );

    expect(
      enrichFailureAssessment(first)
    ).toEqual(first);

  });

});
