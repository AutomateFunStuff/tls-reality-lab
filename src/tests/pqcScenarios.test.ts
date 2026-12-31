import { describe, it, expect } from "vitest";

import {
  getPQCScenarios,
  getPQCScenario,
  getDefaultPQCScenario,
  DEFAULT_PQC_SCENARIO_ID,
} from "../data/pqcScenarios";

import {
  classifyPQCAlgorithm,
} from "../data/pqcAlgorithms";


// ==========================================
// 1. Registry Integrity - 8 tests
// ==========================================

describe("PQC Scenario Registry", () => {

  it("contains 12 scenarios", () => {

    expect(getPQCScenarios())
      .toHaveLength(12);

  });

  it("contains unique scenario IDs", () => {

    const scenarios = getPQCScenarios();

    expect(
      new Set(scenarios.map(item => item.id)).size
    ).toBe(12);

  });

  it("contains titles for all scenarios", () => {

    expect(
      getPQCScenarios().every(
        item => item.title.trim().length > 0
      )
    ).toBe(true);

  });

  it("contains descriptions for all scenarios", () => {

    expect(
      getPQCScenarios().every(
        item => item.description.trim().length > 0
      )
    ).toBe(true);

  });

  it("contains only simulated scenarios", () => {

    expect(
      getPQCScenarios().every(
        item => item.source === "SIMULATED"
      )
    ).toBe(true);

  });

  it("resolves the default scenario", () => {

    expect(getDefaultPQCScenario().id)
      .toBe(DEFAULT_PQC_SCENARIO_ID);

  });

  it("rejects unknown scenario IDs", () => {

    expect(getPQCScenario("unknown"))
      .toBeUndefined();

  });

  it("uses hybrid RSA as the default", () => {

    expect(getDefaultPQCScenario().id)
      .toBe("pqc-03-hybrid-rsa");

  });

});


// ==========================================
// 2. Key Establishment - 12 tests
// ==========================================

describe("PQC Key Establishment Metadata", () => {

  it.each([

    ["pqc-01-classical-rsa", "CLASSICAL"],

    ["pqc-02-classical-ecdsa", "CLASSICAL"],

    ["pqc-03-hybrid-rsa", "HYBRID"],

    ["pqc-04-hybrid-ecdsa", "HYBRID"],

    ["pqc-05-hybrid-mixed-pki", "HYBRID"],

    ["pqc-06-hybrid-pqc-pki", "HYBRID"],

    ["pqc-07-pure-pqc", "POST_QUANTUM"],

    ["pqc-08-hybrid-classical-mtls", "HYBRID"],

    ["pqc-09-hybrid-pqc-mtls", "HYBRID"],

    ["pqc-10-classical-fallback", "CLASSICAL"],

    ["pqc-11-incomplete-metadata", "UNKNOWN"],

    ["pqc-12-contradictory-metadata", "HYBRID"],

  ])(
    "%s reports group classification %s",
    (id, expected) => {

      const scenario = getPQCScenario(id)!;

      expect(
        classifyPQCAlgorithm(
          scenario.negotiation.selectedGroup ?? "",
          "KEY_ESTABLISHMENT"
        )
      ).toBe(expected);

    }
  );

});


// ==========================================
// 3. Authentication Metadata - 8 tests
// ==========================================

describe("PQC Authentication Metadata", () => {

  it("reports classical RSA authentication", () => {

    const scenario =
      getPQCScenario("pqc-01-classical-rsa")!;

    expect(
      scenario.negotiation.serverSignatureScheme
    ).toBe("rsa_pss_rsae_sha256");

  });

  it("reports classical ECDSA authentication", () => {

    const scenario =
      getPQCScenario("pqc-04-hybrid-ecdsa")!;

    expect(
      scenario.negotiation.serverSignatureScheme
    ).toBe("ecdsa_secp256r1_sha256");

  });

  it("recognizes the PQC signature algorithm", () => {

    const scenario =
      getPQCScenario("pqc-05-hybrid-mixed-pki")!;

    expect(
      classifyPQCAlgorithm(
        scenario.negotiation.serverSignatureScheme!,
        "DIGITAL_SIGNATURE"
      )
    ).toBe("POST_QUANTUM");

  });

  it("preserves classical issuing signatures in mixed PKI", () => {

    const scenario =
      getPQCScenario("pqc-05-hybrid-mixed-pki")!;

    const leaf =
      scenario.serverAuthentication.certificateChain![0];

    expect(leaf.publicKeyAlgorithm)
      .toBe("ML-DSA-65");

    expect(leaf.signatureAlgorithm)
      .toBe("sha256WithRSAEncryption");

  });

  it("contains a PQC server certificate chain", () => {

    const scenario =
      getPQCScenario("pqc-06-hybrid-pqc-pki")!;

    expect(
      scenario.serverAuthentication.certificateChain!
        .every(item =>
          classifyPQCAlgorithm(
            item.signatureAlgorithm ?? "",
            "DIGITAL_SIGNATURE"
          ) === "POST_QUANTUM"
        )
    ).toBe(true);

  });

  it("marks the last certificate as trust anchor", () => {

    const chain =
      getDefaultPQCScenario()
        .serverAuthentication.certificateChain!;

    expect(chain.at(-1)?.isTrustAnchor)
      .toBe(true);

  });

  it("requires client authentication in mTLS", () => {

    const scenario =
      getPQCScenario("pqc-08-hybrid-classical-mtls")!;

    expect(scenario.clientAuthenticationPolicy)
      .toBe("REQUIRED");

    expect(scenario.clientAuthentication)
      .not.toBeNull();

  });

  it("reports PQC client authentication", () => {

    const scenario =
      getPQCScenario("pqc-09-hybrid-pqc-mtls")!;

    expect(
      classifyPQCAlgorithm(
        scenario.negotiation.clientSignatureScheme!,
        "DIGITAL_SIGNATURE"
      )
    ).toBe("POST_QUANTUM");

    expect(
      scenario.clientAuthentication?.certificateChain
    ).toHaveLength(3);

  });

});


// ==========================================
// 4. Evidence Consistency - 8 tests
// ==========================================

describe("PQC Scenario Evidence", () => {

  it("preserves hybrid capability during classical selection", () => {

    const scenario =
      getPQCScenario("pqc-10-classical-fallback")!;

    expect(
      scenario.clientCapabilities.supportedGroups
    ).toContain("X25519MLKEM768");

    expect(
      scenario.serverCapabilities.supportedGroups
    ).toContain("X25519MLKEM768");

    expect(scenario.negotiation.selectedGroup)
      .toBe("X25519");

  });

  it("preserves unknown selected group", () => {

    const scenario =
      getPQCScenario("pqc-11-incomplete-metadata")!;

    expect(scenario.negotiation.selectedGroup)
      .toBeNull();

  });

  it("preserves unknown handshake completion", () => {

    const scenario =
      getPQCScenario("pqc-11-incomplete-metadata")!;

    expect(scenario.negotiation.handshakeCompleted)
      .toBeNull();

  });

  it("preserves unknown certificate chain", () => {

    const scenario =
      getPQCScenario("pqc-11-incomplete-metadata")!;

    expect(
      scenario.serverAuthentication.certificateChain
    ).toBeNull();

  });

  it("contains deliberate contradictory group metadata", () => {

    const scenario =
      getPQCScenario("pqc-12-contradictory-metadata")!;

    expect(
      scenario.clientCapabilities.supportedGroups
    ).not.toContain(
      scenario.negotiation.selectedGroup
    );

  });

  it("keeps all other reported groups consistent", () => {

    for (const scenario of getPQCScenarios()) {

      if (
        scenario.id ===
          "pqc-12-contradictory-metadata" ||
        scenario.negotiation.selectedGroup === null
      ) continue;

      expect(
        scenario.clientCapabilities.supportedGroups
      ).toContain(
        scenario.negotiation.selectedGroup
      );

      expect(
        scenario.serverCapabilities.supportedGroups
      ).toContain(
        scenario.negotiation.selectedGroup
      );

    }

  });

  it("does not report client authentication for ordinary TLS", () => {

    for (const scenario of getPQCScenarios()) {

      if (
        scenario.clientAuthenticationPolicy !==
        "NOT_REQUESTED"
      ) continue;

      expect(scenario.clientAuthentication)
        .toBeNull();

      expect(scenario.negotiation.clientSignatureScheme)
        .toBeNull();

    }

  });

  it("labels standalone PQC as conceptual", () => {

    const scenario =
      getPQCScenario("pqc-07-pure-pqc")!;

    expect(scenario.title)
      .toContain("Conceptual");

    expect(scenario.description)
      .toContain(
        "Implementation compatibility is not established"
      );

  });

});


// ==========================================
// 5. Registry Isolation - 4 tests
// ==========================================

describe("PQC Scenario Isolation", () => {

  it("isolates scenario registry results", () => {

    const scenarios = getPQCScenarios();

    scenarios[0].title = "Modified";

    expect(getPQCScenarios()[0].title)
      .not.toBe("Modified");

  });

  it("isolates nested capability arrays", () => {

    const scenario = getDefaultPQCScenario();

    scenario.clientCapabilities.supportedGroups!
      .push("Modified");

    expect(
      getDefaultPQCScenario()
        .clientCapabilities.supportedGroups
    ).not.toContain("Modified");

  });

  it("isolates certificate chain metadata", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverAuthentication
      .certificateChain![0]
      .publicKeyAlgorithm = "Modified";

    expect(
      getDefaultPQCScenario()
        .serverAuthentication
        .certificateChain![0]
        .publicKeyAlgorithm
    ).not.toBe("Modified");

  });

  it("isolates client and server capabilities", () => {

    const scenario = getDefaultPQCScenario();

    scenario.clientCapabilities.supportedGroups!
      .push("Modified");

    expect(
      scenario.serverCapabilities.supportedGroups
    ).not.toContain("Modified");

  });

});
