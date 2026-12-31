import { describe, it, expect } from "vitest";

import {
  getDefaultPQCScenario,
  getPQCScenario,
} from "../data/pqcScenarios";

import {
  classifyPQCChainCertificates,
  assessPQCChainStructure,
  assessPQCIssuerConsistency,
  assessPQCChainSignatures,
  assessPQCChainTrust,
  assessPQCChainIdentity,
  assessPQCServerCertificateChain,
  assessPQCClientCertificateChain,
} from "../services/pqcCertificateChainEngine";


// 1. Scenario integration - 12 tests

describe("PQC Certificate Chain Integration", () => {

  it.each([
    ["pqc-01-classical-rsa", "CLASSICAL_ONLY"],
    ["pqc-02-classical-ecdsa", "CLASSICAL_ONLY"],
    ["pqc-03-hybrid-rsa", "CLASSICAL_ONLY"],
    ["pqc-04-hybrid-ecdsa", "CLASSICAL_ONLY"],
    ["pqc-05-hybrid-mixed-pki", "PARTIALLY_READY"],
    ["pqc-06-hybrid-pqc-pki", "POST_QUANTUM_READY"],
    ["pqc-07-pure-pqc", "POST_QUANTUM_READY"],
    ["pqc-08-hybrid-classical-mtls", "CLASSICAL_ONLY"],
    ["pqc-09-hybrid-pqc-mtls", "POST_QUANTUM_READY"],
    ["pqc-10-classical-fallback", "CLASSICAL_ONLY"],
    ["pqc-11-incomplete-metadata", "UNKNOWN"],
    ["pqc-12-contradictory-metadata", "CLASSICAL_ONLY"],
  ])(
    "%s produces chain readiness %s",
    (id, expected) => {

      const scenario = getPQCScenario(id)!;

      expect(
        assessPQCServerCertificateChain(scenario)
          .readiness
      ).toBe(expected);

    }
  );

});


// 2. Chain structure - 6 tests

describe("Certificate Chain Structure", () => {

  it("accepts complete reported chain", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    expect(
      assessPQCChainStructure(auth, "SERVER").status
    ).toBe("PASS");

  });

  it("preserves missing chain metadata", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    auth.certificateChain = null;

    expect(
      assessPQCChainStructure(auth, "SERVER").status
    ).toBe("UNKNOWN");

  });

  it("rejects an empty chain", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    auth.certificateChain = [];

    expect(
      assessPQCChainStructure(auth, "SERVER").status
    ).toBe("FAIL");

  });

  it("detects multiple trust anchors", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    auth.certificateChain![0].isTrustAnchor = true;

    expect(
      assessPQCChainStructure(auth, "SERVER").status
    ).toBe("FAIL");

  });

  it("preserves incomplete chain status", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    auth.chainComplete = false;

    expect(
      assessPQCChainStructure(auth, "SERVER").status
    ).toBe("UNKNOWN");

  });

  it("preserves missing trust-anchor metadata", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    auth.certificateChain![2].isTrustAnchor = null;

    expect(
      assessPQCChainStructure(auth, "SERVER").status
    ).toBe("UNKNOWN");

  });

});


// 3. Issuer consistency - 5 tests

describe("Certificate Issuer Consistency", () => {

  it("accepts consistent RSA issuer metadata", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    expect(
      assessPQCIssuerConsistency(auth, "SERVER").status
    ).toBe("PASS");

  });

  it("detects RSA issuer key-size contradiction", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    auth.certificateChain![0]
      .issuerPublicKeyAlgorithm = "RSA 2048";

    expect(
      assessPQCIssuerConsistency(auth, "SERVER").status
    ).toBe("FAIL");

  });

  it("detects issuer family contradiction", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    auth.certificateChain![0]
      .issuerPublicKeyAlgorithm = "ML-DSA-65";

    expect(
      assessPQCIssuerConsistency(auth, "SERVER").status
    ).toBe("FAIL");

  });

  it("preserves missing issuer algorithm", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    auth.certificateChain![0]
      .issuerPublicKeyAlgorithm = null;

    expect(
      assessPQCIssuerConsistency(auth, "SERVER").status
    ).toBe("UNKNOWN");

  });

  it("detects ML-DSA issuer parameter contradiction", () => {

    const scenario =
      getPQCScenario("pqc-06-hybrid-pqc-pki")!;

    scenario.serverAuthentication.certificateChain![0]
      .issuerPublicKeyAlgorithm = "ML-DSA-87";

    expect(
      assessPQCIssuerConsistency(
        scenario.serverAuthentication,
        "SERVER"
      ).status
    ).toBe("FAIL");

  });

});


// 4. Signature compatibility - 5 tests

describe("Certificate Signature Compatibility", () => {

  it("accepts classical certificate signatures", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    expect(
      assessPQCChainSignatures(auth, "SERVER").status
    ).toBe("PASS");

  });

  it("accepts corrected ML-DSA certificate signatures", () => {

    const scenario =
      getPQCScenario("pqc-06-hybrid-pqc-pki")!;

    expect(
      assessPQCChainSignatures(
        scenario.serverAuthentication,
        "SERVER"
      ).status
    ).toBe("PASS");

  });

  it("detects ML-DSA signature parameter mismatch", () => {

    const scenario =
      getPQCScenario("pqc-06-hybrid-pqc-pki")!;

    scenario.serverAuthentication.certificateChain![1]
      .signatureAlgorithm = "ML-DSA-65";

    expect(
      assessPQCChainSignatures(
        scenario.serverAuthentication,
        "SERVER"
      ).status
    ).toBe("FAIL");

  });

  it("detects signature family mismatch", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    auth.certificateChain![0]
      .signatureAlgorithm = "ML-DSA-65";

    expect(
      assessPQCChainSignatures(auth, "SERVER").status
    ).toBe("FAIL");

  });

  it("preserves unknown certificate signature", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    auth.certificateChain![0]
      .signatureAlgorithm = null;

    expect(
      assessPQCChainSignatures(auth, "SERVER").status
    ).toBe("UNKNOWN");

  });

});


// 5. Trust and identity - 4 tests

describe("Certificate Trust and Identity", () => {

  it("accepts reported successful trust validation", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    expect(
      assessPQCChainTrust(auth, "SERVER").status
    ).toBe("PASS");

  });

  it("blocks readiness when trust validation fails", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverAuthentication.trustValidated =
      false;

    expect(
      assessPQCServerCertificateChain(scenario)
        .readiness
    ).toBe("UNKNOWN");

  });

  it("preserves unknown identity validation", () => {

    const auth =
      getDefaultPQCScenario().serverAuthentication;

    auth.identityValidated = null;

    expect(
      assessPQCChainIdentity(auth, "SERVER").status
    ).toBe("UNKNOWN");

  });

  it("blocks readiness when identity validation fails", () => {

    const scenario = getDefaultPQCScenario();

    scenario.serverAuthentication.identityValidated =
      false;

    expect(
      assessPQCServerCertificateChain(scenario)
        .readiness
    ).toBe("UNKNOWN");

  });

});


// 6. Client certificate chains - 4 tests

describe("Client Certificate Chains", () => {

  it("marks ordinary TLS as not applicable", () => {

    expect(
      assessPQCClientCertificateChain(
        getDefaultPQCScenario()
      ).readiness
    ).toBe("NOT_APPLICABLE");

  });

  it("classifies classical mTLS certificate chains", () => {

    const scenario =
      getPQCScenario(
        "pqc-08-hybrid-classical-mtls"
      )!;

    expect(
      assessPQCClientCertificateChain(scenario)
        .readiness
    ).toBe("CLASSICAL_ONLY");

  });

  it("classifies PQC mTLS certificate chains", () => {

    const scenario =
      getPQCScenario("pqc-09-hybrid-pqc-mtls")!;

    expect(
      assessPQCClientCertificateChain(scenario)
        .readiness
    ).toBe("POST_QUANTUM_READY");

  });

  it("preserves missing required client chain", () => {

    const scenario = getDefaultPQCScenario();

    scenario.clientAuthenticationPolicy =
      "REQUIRED";

    expect(
      assessPQCClientCertificateChain(scenario)
        .readiness
    ).toBe("UNKNOWN");

  });

});


// 7. Dependency classification and safety - 4 tests

describe("Certificate Chain Assessment Safety", () => {

  it("excludes trust-anchor self-signatures", () => {

    const scenario =
      getPQCScenario("pqc-06-hybrid-pqc-pki")!;

    scenario.serverAuthentication.certificateChain![2]
      .signatureAlgorithm = null;

    const certificates =
      classifyPQCChainCertificates(
        scenario.serverAuthentication
      );

    expect(
      certificates[2].signatureApplicable
    ).toBe(false);

    expect(
      assessPQCServerCertificateChain(scenario)
        .readiness
    ).toBe("POST_QUANTUM_READY");

  });

  it("counts mixed PKI algorithm dependencies", () => {

    const scenario =
      getPQCScenario("pqc-05-hybrid-mixed-pki")!;

    const result =
      assessPQCServerCertificateChain(scenario);

    expect(result.classicalDependencies).toBe(4);

    expect(result.postQuantumDependencies).toBe(1);

    expect(result.unknownDependencies).toBe(0);

  });

  it("counts all PQC path dependencies", () => {

    const scenario =
      getPQCScenario("pqc-06-hybrid-pqc-pki")!;

    const result =
      assessPQCServerCertificateChain(scenario);

    expect(result.classicalDependencies).toBe(0);

    expect(result.postQuantumDependencies).toBe(5);

    expect(result.unknownDependencies).toBe(0);

  });

  it("does not mutate input metadata", () => {

    const scenario =
      getPQCScenario("pqc-09-hybrid-pqc-mtls")!;

    const original = structuredClone(scenario);

    assessPQCServerCertificateChain(scenario);
    assessPQCClientCertificateChain(scenario);

    expect(scenario).toEqual(original);

  });

});
