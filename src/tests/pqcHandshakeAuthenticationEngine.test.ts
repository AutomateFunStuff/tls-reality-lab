import { describe, it, expect } from "vitest";

import {
  getDefaultPQCScenario,
  getPQCScenario,
} from "../data/pqcScenarios";

import {
  assessSignatureCompatibility,
  assessHandshakeSignatureBinding,
  assessSignatureCapabilities,
  assessPQCServerAuthentication,
  assessPQCClientAuthentication,
} from "../services/pqcHandshakeAuthenticationEngine";

// 1. Algorithm compatibility - 16 tests

describe("Signature Compatibility", () => {

  it.each([
    ["RSA 2048", "rsa_pss_rsae_sha256", "CONDITIONAL"],
    ["RSA 4096", "rsa_pss_pss_sha384", "CONDITIONAL"],
    ["ECDSA P-256", "ecdsa_secp256r1_sha256", "MATCHED"],
    ["ECDSA P-384", "ecdsa_secp384r1_sha384", "MATCHED"],
    ["ECDSA P-384", "ecdsa_secp256r1_sha256", "MISMATCH"],
    ["ECDSA P-256", "ecdsa_secp384r1_sha384", "MISMATCH"],
    ["Ed25519", "ed25519", "MATCHED"],
    ["Ed448", "ed448", "MATCHED"],
    ["Ed448", "ed25519", "MISMATCH"],
    ["ML-DSA-44", "mldsa44", "MATCHED"],
    ["ML-DSA-65", "mldsa65", "MATCHED"],
    ["ML-DSA-87", "mldsa87", "MATCHED"],
    ["ML-DSA-87", "mldsa65", "MISMATCH"],
    ["RSA 2048", "mldsa65", "MISMATCH"],
    ["ML-DSA-65", "rsa_pss_rsae_sha256", "MISMATCH"],
    ["unknown", "mldsa65", "UNKNOWN"],
  ])(
    "%s with %s produces %s",
    (key, signature, expected) => {
      expect(
        assessSignatureCompatibility(key, signature)
      ).toBe(expected);
    }
  );
});

// 2. TLS signature bindings - 6 tests

describe("TLS Signature Bindings", () => {

  it.each([
    ["rsa_pss_rsae_sha256", "PASS"],
    ["ecdsa_secp256r1_sha256", "PASS"],
    ["rsa_pkcs1_sha256", "FAIL"],
    ["mldsa65", "UNKNOWN"],
    ["unknown-signature", "UNKNOWN"],
    [null, "UNKNOWN"],
  ] as const)(
    "assesses %s as %s",
    (scheme, expected) => {
      const scenario = getDefaultPQCScenario();

      scenario.negotiation.serverSignatureScheme =
        scheme;

      expect(
        assessHandshakeSignatureBinding(
          scenario,
          "SERVER"
        ).status
      ).toBe(expected);
    }
  );
});

// 3. Signature capabilities - 4 tests

describe("Signature Capability Validation", () => {

  it("accepts consistent capabilities", () => {
    expect(
      assessSignatureCapabilities(
        getDefaultPQCScenario(),
        "SERVER"
      ).status
    ).toBe("PASS");
  });

  it("detects client contradiction", () => {
    const scenario = getDefaultPQCScenario();

    scenario.clientCapabilities.signatureAlgorithms =
      ["ecdsa_secp256r1_sha256"];

    expect(
      assessSignatureCapabilities(
        scenario,
        "SERVER"
      ).status
    ).toBe("FAIL");
  });

  it("detects server contradiction", () => {
    const scenario = getDefaultPQCScenario();

    scenario.serverCapabilities.signatureAlgorithms =
      [];

    expect(
      assessSignatureCapabilities(
        scenario,
        "SERVER"
      ).status
    ).toBe("FAIL");
  });

  it("preserves unknown capabilities", () => {
    const scenario = getDefaultPQCScenario();

    scenario.clientCapabilities.signatureAlgorithms =
      null;

    expect(
      assessSignatureCapabilities(
        scenario,
        "SERVER"
      ).status
    ).toBe("UNKNOWN");
  });
});

// 4. Server authentication - 6 tests

describe("Server Authentication", () => {

  it("preserves conditional RSA compatibility", () => {
    const result = assessPQCServerAuthentication(
      getDefaultPQCScenario()
    );

    expect(result.reportedClassification)
      .toBe("CLASSICAL");

    expect(result.compatibility)
      .toBe("CONDITIONAL");

    expect(result.readiness)
      .toBe("UNKNOWN");
  });

  it("validates classical ECDSA metadata", () => {
    const scenario =
      getPQCScenario("pqc-04-hybrid-ecdsa")!;

    expect(
      assessPQCServerAuthentication(scenario)
        .readiness
    ).toBe("CLASSICAL_ONLY");
  });

  it("recognizes PQC authentication without claiming TLS readiness", () => {
    const scenario =
      getPQCScenario("pqc-05-hybrid-mixed-pki")!;

    const result =
      assessPQCServerAuthentication(scenario);

    expect(result.reportedClassification)
      .toBe("POST_QUANTUM");

    expect(result.compatibility)
      .toBe("MATCHED");

    expect(result.readiness)
      .toBe("UNKNOWN");
  });

  it("preserves incomplete authentication metadata", () => {
    const scenario =
      getPQCScenario("pqc-11-incomplete-metadata")!;

    expect(
      assessPQCServerAuthentication(scenario)
        .readiness
    ).toBe("UNKNOWN");
  });

  it("rejects incompatible certificate parameters", () => {
    const scenario =
      getPQCScenario("pqc-06-hybrid-pqc-pki")!;

    scenario.serverAuthentication
      .certificateChain![0]
      .publicKeyAlgorithm = "ML-DSA-87";

    const result =
      assessPQCServerAuthentication(scenario);

    expect(result.compatibility)
      .toBe("MISMATCH");

    expect(result.readiness)
      .toBe("UNKNOWN");
  });

  it("does not validate failed handshakes", () => {
    const scenario =
      getPQCScenario("pqc-04-hybrid-ecdsa")!;

    scenario.negotiation.handshakeCompleted =
      false;

    expect(
      assessPQCServerAuthentication(scenario)
        .readiness
    ).toBe("UNKNOWN");
  });
});

// 5. Client authentication - 6 tests

describe("Client Authentication", () => {

  it("marks ordinary TLS as not applicable", () => {
    expect(
      assessPQCClientAuthentication(
        getDefaultPQCScenario()
      ).readiness
    ).toBe("NOT_APPLICABLE");
  });

  it("recognizes classical mTLS authentication", () => {
    const scenario =
      getPQCScenario(
        "pqc-08-hybrid-classical-mtls"
      )!;

    const result =
      assessPQCClientAuthentication(scenario);

    expect(result.reportedClassification)
      .toBe("CLASSICAL");

    expect(result.compatibility)
      .toBe("CONDITIONAL");
  });

  it("recognizes PQC mTLS authentication", () => {
    const scenario =
      getPQCScenario("pqc-09-hybrid-pqc-mtls")!;

    const result =
      assessPQCClientAuthentication(scenario);

    expect(result.reportedClassification)
      .toBe("POST_QUANTUM");

    expect(result.compatibility)
      .toBe("MATCHED");

    expect(result.readiness)
      .toBe("UNKNOWN");
  });

  it("preserves missing required authentication", () => {
    const scenario = getDefaultPQCScenario();

    scenario.clientAuthenticationPolicy =
      "REQUIRED";

    expect(
      assessPQCClientAuthentication(scenario)
        .readiness
    ).toBe("UNKNOWN");
  });

  it("detects contradictory client authentication policy", () => {
    const scenario =
      getPQCScenario("pqc-09-hybrid-pqc-mtls")!;

    scenario.clientAuthenticationPolicy =
      "NOT_REQUESTED";

    expect(
      assessPQCClientAuthentication(scenario)
        .findings[0].status
    ).toBe("FAIL");
  });

  it("preserves unknown client authentication policy", () => {
    const scenario = getDefaultPQCScenario();

    scenario.clientAuthenticationPolicy =
      "UNKNOWN";

    expect(
      assessPQCClientAuthentication(scenario)
        .readiness
    ).toBe("UNKNOWN");
  });
});

// 6. Safety and isolation - 2 tests

describe("Authentication Assessment Safety", () => {

  it("does not mutate scenario metadata", () => {
    const scenario =
      getPQCScenario("pqc-09-hybrid-pqc-mtls")!;

    const original = structuredClone(scenario);

    assessPQCServerAuthentication(scenario);
    assessPQCClientAuthentication(scenario);

    expect(scenario).toEqual(original);
  });

  it("produces deterministic assessment results", () => {
    const scenario = getDefaultPQCScenario();

    expect(
      assessPQCServerAuthentication(scenario)
    ).toEqual(
      assessPQCServerAuthentication(scenario)
    );
  });
});
