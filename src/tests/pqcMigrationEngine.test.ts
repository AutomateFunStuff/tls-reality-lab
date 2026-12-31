import {
  describe,
  it,
  expect,
} from "vitest";

import {
  getDefaultPQCScenario,
  getPQCScenario,
  getPQCScenarios,
} from "../data/pqcScenarios";

import {
  getPQCMigrationCatalog,
  rankPQCMigrationRecommendations,
  deduplicatePQCMigrationRecommendations,
  generatePQCMigrationRecommendations,
} from "../services/pqcMigrationEngine";

function recommendationIds(id: string): string[] {

  return generatePQCMigrationRecommendations(
    getPQCScenario(id)!
  ).map(item => item.id);

}


// ==========================================
// 1. Catalog Integrity - 8 tests
// ==========================================

describe("PQC Migration Catalog", () => {

  it("contains twelve recommendations", () => {

    expect(getPQCMigrationCatalog())
      .toHaveLength(12);

  });

  it("contains unique recommendation identifiers", () => {

    const items = getPQCMigrationCatalog();

    expect(
      new Set(items.map(item => item.id)).size
    ).toBe(items.length);

  });

  it("contains meaningful titles", () => {

    for (const item of getPQCMigrationCatalog()) {

      expect(item.title.trim().length)
        .toBeGreaterThan(0);

    }

  });

  it("contains meaningful descriptions", () => {

    for (const item of getPQCMigrationCatalog()) {

      expect(item.description.trim().length)
        .toBeGreaterThan(0);

    }

  });

  it("contains validation steps", () => {

    for (const item of getPQCMigrationCatalog()) {

      expect(item.validationSteps.length)
        .toBeGreaterThan(0);

    }

  });

  it("contains security considerations", () => {

    for (const item of getPQCMigrationCatalog()) {

      expect(item.securityConsiderations.length)
        .toBeGreaterThan(0);

    }

  });

  it("contains HTTPS standards references", () => {

    for (const item of getPQCMigrationCatalog()) {

      expect(item.references.length)
        .toBeGreaterThan(0);

      for (const reference of item.references) {

        expect(reference.url.startsWith("https://"))
          .toBe(true);

      }

    }

  });

  it("returns independent catalog copies", () => {

    const catalog = getPQCMigrationCatalog();

    catalog[0].title = "Modified";

    expect(getPQCMigrationCatalog()[0].title)
      .not.toBe("Modified");

  });

});


// ==========================================
// 2. Scenario Integration - 12 tests
// ==========================================

describe("PQC Migration Scenario Integration", () => {

  it.each([

    [
      "pqc-01-classical-rsa",
      "evaluate-hybrid-key-establishment",
    ],

    [
      "pqc-02-classical-ecdsa",
      "evaluate-hybrid-key-establishment",
    ],

    [
      "pqc-03-hybrid-rsa",
      "maintain-pqc-regression-testing",
    ],

    [
      "pqc-04-hybrid-ecdsa",
      "migrate-server-authentication",
    ],

    [
      "pqc-05-hybrid-mixed-pki",
      "evaluate-certificate-chain-migration",
    ],

    [
      "pqc-06-hybrid-pqc-pki",
      "verify-server-signature-binding",
    ],

    [
      "pqc-07-pure-pqc",
      "complete-negotiation-evidence",
    ],

    [
      "pqc-08-hybrid-classical-mtls",
      "migrate-client-authentication",
    ],

    [
      "pqc-09-hybrid-pqc-mtls",
      "verify-client-signature-binding",
    ],

    [
      "pqc-10-classical-fallback",
      "investigate-classical-selection",
    ],

    [
      "pqc-11-incomplete-metadata",
      "complete-negotiation-evidence",
    ],

    [
      "pqc-12-contradictory-metadata",
      "resolve-assessment-failures",
    ],

  ])(

    "%s includes %s",

    (id, expected) => {

      expect(recommendationIds(id))
        .toContain(expected);

    }

  );

});


// ==========================================
// 3. Recommendation Ranking - 6 tests
// ==========================================

describe("PQC Recommendation Ranking", () => {

  it("ranks immediate recommendations first", () => {

    const ranked =
      rankPQCMigrationRecommendations(
        getPQCMigrationCatalog()
      );

    expect(ranked[0].priority)
      .toBe("IMMEDIATE");

  });

  it("ranks informational recommendations last", () => {

    const ranked =
      rankPQCMigrationRecommendations(
        getPQCMigrationCatalog()
      );

    expect(ranked.at(-1)?.priority)
      .toBe("INFORMATIONAL");

  });

  it("ranks high priority before normal", () => {

    const ranked =
      rankPQCMigrationRecommendations(
        getPQCMigrationCatalog()
      );

    expect(
      ranked.findIndex(
        item => item.priority === "HIGH"
      )
    ).toBeLessThan(

      ranked.findIndex(
        item => item.priority === "NORMAL"
      )

    );

  });

  it("removes duplicate recommendations", () => {

    const item = getPQCMigrationCatalog()[0];

    expect(
      deduplicatePQCMigrationRecommendations(
        [item, item, item]
      )
    ).toHaveLength(1);

  });

  it("preserves the highest duplicate priority", () => {

    const item = getPQCMigrationCatalog()[0];

    const result =
      deduplicatePQCMigrationRecommendations([

        {
          ...item,
          priority: "NORMAL",
        },

        {
          ...item,
          priority: "HIGH",
        },

      ]);

    expect(result).toHaveLength(1);

    expect(result[0].priority)
      .toBe("HIGH");

  });

  it("does not mutate the ranking input", () => {

    const items = getPQCMigrationCatalog();

    const original = structuredClone(items);

    rankPQCMigrationRecommendations(items);

    expect(items).toEqual(original);

  });

});


// ==========================================
// 4. Assessment Guardrails - 8 tests
// ==========================================

describe("PQC Migration Guardrails", () => {

  it("blocks migration conclusions on contradictions", () => {

    const ids = recommendationIds(
      "pqc-12-contradictory-metadata"
    );

    expect(ids).toEqual([
      "resolve-assessment-failures",
    ]);

  });

  it("blocks migration conclusions on failed trust", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverAuthentication.trustValidated =
      false;

    const result =
      generatePQCMigrationRecommendations(
        scenario
      );

    expect(result.map(item => item.id))
      .toEqual(["resolve-assessment-failures"]);

  });

  it("does not recommend hybrid migration when already negotiated", () => {

    expect(
      recommendationIds("pqc-03-hybrid-rsa")
    ).not.toContain(
      "evaluate-hybrid-key-establishment"
    );

  });

  it("does not recommend PQC regression readiness for classical negotiation", () => {

    expect(
      recommendationIds("pqc-01-classical-rsa")
    ).not.toContain(
      "maintain-pqc-regression-testing"
    );

  });

  it("does not recommend client migration for ordinary TLS", () => {

    expect(
      recommendationIds("pqc-03-hybrid-rsa")
    ).not.toContain(
      "migrate-client-authentication"
    );

  });

  it("does not recommend classical chain migration for complete PQC chains", () => {

    expect(
      recommendationIds("pqc-06-hybrid-pqc-pki")
    ).not.toContain(
      "evaluate-certificate-chain-migration"
    );

  });

  it("does not apply RSA parameter checks to ECDSA", () => {

    expect(
      recommendationIds("pqc-04-hybrid-ecdsa")
    ).not.toContain(
      "validate-rsa-parameters"
    );

  });

  it("requests additional certificate evidence when incomplete", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverAuthentication.chainComplete =
      false;

    const result =
      generatePQCMigrationRecommendations(
        scenario
      );

    expect(result.map(item => item.id))
      .toContain("complete-certificate-evidence");

  });

});


// ==========================================
// 5. Scope and Safety - 6 tests
// ==========================================

describe("PQC Endpoint Migration Safety", () => {

  it("does not target ADC infrastructure", () => {

    for (const item of getPQCMigrationCatalog()) {

      expect(item.target).not.toBe("ADC");

    }

  });

  it("does not include vendor-specific recommendations", () => {

    const catalog = JSON.stringify(
      getPQCMigrationCatalog()
    );

    expect(catalog).not.toMatch(
      /\b(F5|Citrix|NetScaler|BIG-IP|iControl|NITRO)\b/i
    );

  });

  it("does not include backend discovery recommendations", () => {

    const catalog = JSON.stringify(
      getPQCMigrationCatalog()
    );

    expect(catalog).not.toMatch(
      /\b(backend|back-end|private endpoint discovery)\b/i
    );

  });

  it("does not mutate scenario metadata", () => {

    const scenario =
      getPQCScenario("pqc-09-hybrid-pqc-mtls")!;

    const original =
      structuredClone(scenario);

    generatePQCMigrationRecommendations(
      scenario
    );

    expect(scenario).toEqual(original);

  });

  it("produces deterministic recommendations", () => {

    const scenario = getDefaultPQCScenario();

    expect(
      generatePQCMigrationRecommendations(
        scenario
      )
    ).toEqual(
      generatePQCMigrationRecommendations(
        scenario
      )
    );

  });

  it("produces unique recommendations for every scenario", () => {

    for (const scenario of getPQCScenarios()) {

      const result =
        generatePQCMigrationRecommendations(
          scenario
        );

      expect(
        new Set(
          result.map(item => item.id)
        ).size
      ).toBe(result.length);

    }

  });

});
