import { describe, it, expect } from "vitest";

import {
  getPQCScenario,
  getDefaultPQCScenario,
} from "../data/pqcScenarios";

import {
  assessPQCProtocol,
  assessPQCSelectedGroup,
  assessPQCGroupBinding,
  assessPQCGroupCapabilities,
  assessPQCHandshakeCompletion,
  assessClassicalSelection,
  assessPQCKeyEstablishment,
} from "../services/pqcKeyEstablishmentEngine";


// ==========================================
// 1. Protocol Validation - 6 tests
// ==========================================

describe("PQC Protocol Validation", () => {

  it("accepts consistent TLS 1.3 metadata", () => {

    expect(
      assessPQCProtocol(
        getDefaultPQCScenario()
      ).status
    ).toBe("PASS");

  });

  it("preserves unknown protocol", () => {

    const scenario = getDefaultPQCScenario();

    scenario.negotiation.protocol = null;

    expect(
      assessPQCProtocol(scenario).status
    ).toBe("UNKNOWN");

  });

  it("does not assess TLS 1.2 as TLS 1.3", () => {

    const scenario = getDefaultPQCScenario();

    scenario.negotiation.protocol = "TLS 1.2";

    expect(
      assessPQCProtocol(scenario).status
    ).toBe("UNKNOWN");

  });

  it("detects client protocol contradiction", () => {

    const scenario = getDefaultPQCScenario();

    scenario.clientCapabilities.supportedProtocols = [
      "TLS 1.2",
    ];

    expect(
      assessPQCProtocol(scenario).status
    ).toBe("FAIL");

  });

  it("detects server protocol contradiction", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverCapabilities.supportedProtocols = [
      "TLS 1.2",
    ];

    expect(
      assessPQCProtocol(scenario).status
    ).toBe("FAIL");

  });

  it("preserves unknown endpoint protocol support", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverCapabilities.supportedProtocols =
      null;

    expect(
      assessPQCProtocol(scenario).status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 2. Group Recognition and Binding - 6 tests
// ==========================================

describe("PQC Group Recognition", () => {

  it("recognizes the hybrid group", () => {

    expect(
      assessPQCSelectedGroup(
        getDefaultPQCScenario()
      ).status
    ).toBe("PASS");

  });

  it("rejects unknown group classification", () => {

    const scenario = getDefaultPQCScenario();

    scenario.negotiation.selectedGroup =
      "unknown-group";

    expect(
      assessPQCSelectedGroup(scenario).status
    ).toBe("UNKNOWN");

  });

  it("rejects a signature as a group", () => {

    const scenario = getDefaultPQCScenario();

    scenario.negotiation.selectedGroup =
      "ML-DSA-65";

    expect(
      assessPQCSelectedGroup(scenario).status
    ).toBe("UNKNOWN");

  });

  it("recognizes standardized hybrid binding", () => {

    expect(
      assessPQCGroupBinding(
        getDefaultPQCScenario()
      ).status
    ).toBe("PASS");

  });

  it("preserves unverified standalone ML-KEM binding", () => {

    const scenario =
      getPQCScenario("pqc-07-pure-pqc")!;

    expect(
      assessPQCGroupBinding(scenario).status
    ).toBe("UNKNOWN");

  });

  it("does not equate an algorithm alias with a TLS binding", () => {

    const scenario = getDefaultPQCScenario();

    scenario.negotiation.selectedGroup = "P-256";

    expect(
      assessPQCSelectedGroup(scenario).status
    ).toBe("PASS");

    expect(
      assessPQCGroupBinding(scenario).status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 3. Endpoint Capabilities - 6 tests
// ==========================================

describe("PQC Group Capabilities", () => {

  it("accepts common selected group", () => {

    expect(
      assessPQCGroupCapabilities(
        getDefaultPQCScenario()
      ).status
    ).toBe("PASS");

  });

  it("detects client contradiction", () => {

    const scenario =
      getPQCScenario(
        "pqc-12-contradictory-metadata"
      )!;

    expect(
      assessPQCGroupCapabilities(scenario).status
    ).toBe("FAIL");

  });

  it("detects server contradiction", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverCapabilities.supportedGroups = [
      "X25519",
    ];

    expect(
      assessPQCGroupCapabilities(scenario).status
    ).toBe("FAIL");

  });

  it("preserves missing capabilities", () => {

    const scenario = getDefaultPQCScenario();

    scenario.clientCapabilities.supportedGroups =
      null;

    expect(
      assessPQCGroupCapabilities(scenario).status
    ).toBe("UNKNOWN");

  });

  it("distinguishes an empty list from unknown", () => {

    const scenario = getDefaultPQCScenario();

    scenario.clientCapabilities.supportedGroups = [];

    expect(
      assessPQCGroupCapabilities(scenario).status
    ).toBe("FAIL");

  });

  it("normalizes case and whitespace", () => {

    const scenario = getDefaultPQCScenario();

    scenario.clientCapabilities.supportedGroups = [
      "  x25519mlkem768  ",
    ];

    expect(
      assessPQCGroupCapabilities(scenario).status
    ).toBe("PASS");

  });

});


// ==========================================
// 4. Handshake Completion - 3 tests
// ==========================================

describe("PQC Handshake Completion", () => {

  it.each([

    [true, "PASS"],

    [false, "FAIL"],

    [null, "UNKNOWN"],

  ] as const)(
    "assesses completion %s as %s",
    (completed, expected) => {

      const scenario = getDefaultPQCScenario();

      scenario.negotiation.handshakeCompleted =
        completed;

      expect(
        assessPQCHandshakeCompletion(
          scenario
        ).status
      ).toBe(expected);

    }
  );

});


// ==========================================
// 5. Classical Selection - 3 tests
// ==========================================

describe("Classical Group Selection", () => {

  it("detects classical selection with common hybrid support", () => {

    const scenario =
      getPQCScenario(
        "pqc-10-classical-fallback"
      )!;

    expect(
      assessClassicalSelection(scenario).status
    ).toBe("WARNING");

  });

  it("does not flag ordinary classical capability", () => {

    const scenario =
      getPQCScenario(
        "pqc-01-classical-rsa"
      )!;

    expect(
      assessClassicalSelection(scenario).status
    ).toBe("NOT_APPLICABLE");

  });

  it("does not claim fallback for hybrid selection", () => {

    expect(
      assessClassicalSelection(
        getDefaultPQCScenario()
      ).status
    ).toBe("NOT_APPLICABLE");

  });

});


// ==========================================
// 6. Scenario Integration - 12 tests
// ==========================================

describe("PQC Key Establishment Integration", () => {

  it.each([

    ["pqc-01-classical-rsa", "CLASSICAL_ONLY"],

    ["pqc-02-classical-ecdsa", "CLASSICAL_ONLY"],

    ["pqc-03-hybrid-rsa", "HYBRID_READY"],

    ["pqc-04-hybrid-ecdsa", "HYBRID_READY"],

    ["pqc-05-hybrid-mixed-pki", "HYBRID_READY"],

    ["pqc-06-hybrid-pqc-pki", "HYBRID_READY"],

    ["pqc-07-pure-pqc", "UNKNOWN"],

    ["pqc-08-hybrid-classical-mtls", "HYBRID_READY"],

    ["pqc-09-hybrid-pqc-mtls", "HYBRID_READY"],

    ["pqc-10-classical-fallback", "CLASSICAL_ONLY"],

    ["pqc-11-incomplete-metadata", "UNKNOWN"],

    ["pqc-12-contradictory-metadata", "UNKNOWN"],

  ])(
    "%s produces readiness %s",
    (id, expected) => {

      const scenario = getPQCScenario(id)!;

      expect(
        assessPQCKeyEstablishment(
          scenario
        ).readiness
      ).toBe(expected);

    }
  );

});


// ==========================================
// 7. Safety and Isolation - 4 tests
// ==========================================

describe("PQC Assessment Safety", () => {

  it("preserves reported classification despite contradiction", () => {

    const scenario =
      getPQCScenario(
        "pqc-12-contradictory-metadata"
      )!;

    const result =
      assessPQCKeyEstablishment(scenario);

    expect(result.reportedClassification)
      .toBe("HYBRID");

    expect(result.deploymentMode)
      .toBe("UNKNOWN");

    expect(result.readiness)
      .toBe("UNKNOWN");

  });

  it("does not validate an unsuccessful handshake", () => {

    const scenario = getDefaultPQCScenario();

    scenario.negotiation.handshakeCompleted =
      false;

    expect(
      assessPQCKeyEstablishment(scenario).readiness
    ).toBe("UNKNOWN");

  });

  it("does not modify input metadata", () => {

    const scenario = getDefaultPQCScenario();

    const original = structuredClone(scenario);

    assessPQCKeyEstablishment(scenario);

    expect(scenario).toEqual(original);

  });

  it("produces deterministic results", () => {

    const scenario = getDefaultPQCScenario();

    expect(
      assessPQCKeyEstablishment(scenario)
    ).toEqual(
      assessPQCKeyEstablishment(scenario)
    );

  });

});
