import { describe, it, expect } from "vitest";

import {
  compareCapabilities,
  assessProtocolFailure,
  assessCipherFailure,
  assessGroupFailure,
  assessSignatureFailure,
  assessALPNFailure,
  assessKeyShareFailure,
  assessCapabilityFailures,
} from "../services/failureCapabilityEngine";

import {
  getFailureScenario,
  getDefaultFailureScenario,
} from "../data/failureScenarios";


// ==========================================
// 1. Capability Comparison - 12 tests
// ==========================================

describe("Capability Comparison", () => {

  it("detects identical capabilities", () => {
    expect(
      compareCapabilities(["A"], ["A"]).status
    ).toBe("COMPATIBLE");
  });

  it("detects incompatible capabilities", () => {
    expect(
      compareCapabilities(["A"], ["B"]).status
    ).toBe("INCOMPATIBLE");
  });

  it("detects partial overlap", () => {
    expect(
      compareCapabilities(
        ["A", "B"],
        ["B", "C"]
      ).commonValues
    ).toEqual(["B"]);
  });

  it("identifies client-only capabilities", () => {
    expect(
      compareCapabilities(
        ["A", "B"],
        ["B", "C"]
      ).clientOnly
    ).toEqual(["A"]);
  });

  it("identifies server-only capabilities", () => {
    expect(
      compareCapabilities(
        ["A", "B"],
        ["B", "C"]
      ).serverOnly
    ).toEqual(["C"]);
  });

  it("removes duplicate values", () => {
    expect(
      compareCapabilities(
        ["A", "A"],
        ["A", "A"]
      ).commonValues
    ).toEqual(["A"]);
  });

  it("handles unknown client capabilities", () => {
    expect(
      compareCapabilities(null, ["A"]).status
    ).toBe("UNKNOWN");
  });

  it("handles unknown server capabilities", () => {
    expect(
      compareCapabilities(["A"], null).status
    ).toBe("UNKNOWN");
  });

  it("handles both capability lists unknown", () => {
    expect(
      compareCapabilities(null, null).status
    ).toBe("UNKNOWN");
  });

  it("distinguishes empty from unknown lists", () => {
    expect(
      compareCapabilities([], ["A"]).status
    ).toBe("INCOMPATIBLE");
  });

  it("rejects empty identifiers", () => {
    expect(
      compareCapabilities([""], ["A"]).status
    ).toBe("UNKNOWN");
  });

  it("preserves case-sensitive identifiers", () => {
    expect(
      compareCapabilities(["h2"], ["H2"]).status
    ).toBe("INCOMPATIBLE");
  });

});


// ==========================================
// 2. Protocol Failure - 4 tests
// ==========================================

describe("Protocol Failure", () => {

  it("detects protocol version mismatch", () => {
    const scenario = getFailureScenario(
      "failure-protocol-version"
    )!;

    expect(
      assessProtocolFailure(scenario)?.id
    ).toBe("protocol-version-mismatch");
  });

  it("provides metadata-supported status", () => {
    const scenario = getFailureScenario(
      "failure-protocol-version"
    )!;

    expect(
      assessProtocolFailure(scenario)?.status
    ).toBe("SUPPORTED_BY_METADATA");
  });

  it("does not report compatible versions", () => {
    expect(
      assessProtocolFailure(
        getDefaultFailureScenario()
      )
    ).toBeNull();
  });

  it("preserves missing version metadata", () => {
    const scenario = getDefaultFailureScenario();

    scenario.serverCapabilities.supportedVersions =
      null;

    expect(
      assessProtocolFailure(scenario)?.status
    ).toBe("INSUFFICIENT_EVIDENCE");
  });

});


// ==========================================
// 3. Cipher Failure - 4 tests
// ==========================================

describe("Cipher Failure", () => {

  it("detects cipher mismatch", () => {
    expect(
      assessCipherFailure(
        getDefaultFailureScenario()
      )?.id
    ).toBe("cipher-suite-mismatch");
  });

  it("reports high confidence for no overlap", () => {
    expect(
      assessCipherFailure(
        getDefaultFailureScenario()
      )?.confidence
    ).toBe("HIGH");
  });

  it("does not report common cipher suites", () => {
    const scenario = getDefaultFailureScenario();

    scenario.serverCapabilities.cipherSuites =
      ["TLS_AES_128_GCM_SHA256"];

    expect(
      assessCipherFailure(scenario)
    ).toBeNull();
  });

  it("does not infer mismatch from missing metadata", () => {
    const scenario = getDefaultFailureScenario();

    scenario.clientCapabilities.cipherSuites = null;

    expect(
      assessCipherFailure(scenario)?.status
    ).toBe("INSUFFICIENT_EVIDENCE");
  });

});


// ==========================================
// 4. Group and Signature Failure - 6 tests
// ==========================================

describe("Group and Signature Failure", () => {

  it("detects group mismatch", () => {
    const scenario = getFailureScenario(
      "failure-key-exchange-group"
    )!;

    expect(
      assessGroupFailure(scenario)?.id
    ).toBe("key-exchange-group-mismatch");
  });

  it("does not report compatible groups", () => {
    expect(
      assessGroupFailure(
        getDefaultFailureScenario()
      )
    ).toBeNull();
  });

  it("preserves unknown group metadata", () => {
    const scenario = getDefaultFailureScenario();

    scenario.serverCapabilities.supportedGroups =
      null;

    expect(
      assessGroupFailure(scenario)?.status
    ).toBe("INSUFFICIENT_EVIDENCE");
  });

  it("detects signature algorithm mismatch", () => {
    const scenario = getFailureScenario(
      "failure-signature-algorithm"
    )!;

    expect(
      assessSignatureFailure(scenario)?.id
    ).toBe("signature-algorithm-mismatch");
  });

  it("does not report compatible signatures", () => {
    expect(
      assessSignatureFailure(
        getDefaultFailureScenario()
      )
    ).toBeNull();
  });

  it("preserves unknown signature metadata", () => {
    const scenario = getDefaultFailureScenario();

    scenario.serverCapabilities.signatureAlgorithms =
      null;

    expect(
      assessSignatureFailure(scenario)?.status
    ).toBe("INSUFFICIENT_EVIDENCE");
  });

});


// ==========================================
// 5. ALPN Failure - 4 tests
// ==========================================

describe("ALPN Failure", () => {

  it("detects incompatible ALPN capabilities", () => {
    const scenario = getFailureScenario(
      "failure-alpn"
    )!;

    expect(
      assessALPNFailure(scenario)?.id
    ).toBe("alpn-mismatch");
  });

  it("does not report compatible ALPN", () => {
    expect(
      assessALPNFailure(
        getDefaultFailureScenario()
      )
    ).toBeNull();
  });

  it("does not automatically fail absent ALPN", () => {
    const scenario = getDefaultFailureScenario();

    scenario.clientCapabilities.applicationProtocols =
      [];

    expect(
      assessALPNFailure(scenario)
    ).toBeNull();
  });

  it("preserves unknown ALPN metadata", () => {
    const scenario = getDefaultFailureScenario();

    scenario.serverCapabilities.applicationProtocols =
      null;

    expect(
      assessALPNFailure(scenario)?.status
    ).toBe("INSUFFICIENT_EVIDENCE");
  });

});


// ==========================================
// 6. Key Share Consistency - 6 tests
// ==========================================

describe("Key Share Failure", () => {

  it("detects inconsistent client key share", () => {
    const scenario = getFailureScenario(
      "failure-key-share"
    )!;

    expect(
      assessKeyShareFailure(scenario)?.id
    ).toBe("key-share-inconsistency");
  });

  it("detects inconsistent server key share", () => {
    const scenario = getFailureScenario(
      "failure-key-share"
    )!;

    scenario.negotiation.serverKeyShareGroup =
      "secp384r1";

    expect(
      assessKeyShareFailure(scenario)
        ?.evidence.some(
          item =>
            item.id === "server-key-share-mismatch"
        )
    ).toBe(true);
  });

  it("does not report matching key shares", () => {
    const scenario = getFailureScenario(
      "failure-key-share"
    )!;

    scenario.negotiation.clientKeyShareGroups =
      ["secp256r1"];

    expect(
      assessKeyShareFailure(scenario)
    ).toBeNull();
  });

  it("does not infer mismatch from unknown client shares", () => {
    const scenario = getFailureScenario(
      "failure-key-share"
    )!;

    scenario.negotiation.clientKeyShareGroups =
      null;

    expect(
      assessKeyShareFailure(scenario)
    ).toBeNull();
  });

  it("does not apply TLS 1.3 rules to TLS 1.2", () => {
    const scenario = getFailureScenario(
      "failure-key-share"
    )!;

    scenario.negotiation.selectedVersion =
      "TLS 1.2";

    expect(
      assessKeyShareFailure(scenario)
    ).toBeNull();
  });

  it("does not infer initial share mismatch after retry", () => {
    const scenario = getFailureScenario(
      "failure-key-share"
    )!;

    scenario.negotiation.helloRetryCount = 1;

    expect(
      assessKeyShareFailure(scenario)
    ).toBeNull();
  });

});


// ==========================================
// 7. Consolidated Assessment - 4 tests
// ==========================================

describe("Consolidated Capability Assessment", () => {

  it("prioritizes protocol incompatibility", () => {
    const scenario = getFailureScenario(
      "failure-protocol-version"
    )!;

    expect(
      assessCapabilityFailures(scenario)
        .map(item => item.id)
    ).toEqual([
      "protocol-version-mismatch",
    ]);
  });

  it("prioritizes cipher incompatibility", () => {
    const scenario = getDefaultFailureScenario();

    scenario.serverCapabilities.supportedGroups =
      ["secp384r1"];

    expect(
      assessCapabilityFailures(scenario)
        .map(item => item.id)
    ).toEqual([
      "cipher-suite-mismatch",
    ]);
  });

  it("does not infer capability failure for expired certificate", () => {
    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    expect(
      assessCapabilityFailures(scenario)
    ).toEqual([]);
  });

  it("does not mutate the input scenario", () => {
    const scenario = getFailureScenario(
      "failure-key-share"
    )!;

    const original = structuredClone(scenario);

    assessCapabilityFailures(scenario);

    expect(scenario).toEqual(original);
  });

});
