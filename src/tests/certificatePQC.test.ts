
import { describe, expect, it } from "vitest";

import {
  modernECDSAScenario,
  modernRSAScenario,
  pqcCertificateScenario,
  legacyCertificateScenario,
  mtlsClientCertificateScenario,
} from "../data/certificateScenarios";

import {
  classifyHandshakeAuthentication,
  classifyChainAuthentication,
  assessCertificatePQC,
  assessCertificatePQCFindings,
} from "../services/certificatePQCEngine";


function createClassicalScenario() {

  return structuredClone(
    modernECDSAScenario
  );

}

function createPQCScenario() {

  return structuredClone(
    pqcCertificateScenario
  );

}


// ==========================================
// Handshake authentication tests
// ==========================================

describe("PQC Handshake Authentication", () => {

  it("classifies ECDSA authentication as classical", () => {

    expect(
      classifyHandshakeAuthentication(
        modernECDSAScenario
      )
    ).toBe("CLASSICAL_ONLY");

  });


  it("classifies RSA authentication as classical", () => {

    expect(
      classifyHandshakeAuthentication(
        modernRSAScenario
      )
    ).toBe("CLASSICAL_ONLY");

  });


  it("classifies mTLS ECDSA authentication as classical", () => {

    expect(
      classifyHandshakeAuthentication(
        mtlsClientCertificateScenario
      )
    ).toBe("CLASSICAL_ONLY");

  });


  it.each([

    "mldsa65",
    "ML-DSA-65",

  ])(
    "recognizes matching PQC scheme %s",
    scheme => {

      const scenario = createPQCScenario();

      scenario.handshakeSignatureScheme =
        scheme;

      expect(
        classifyHandshakeAuthentication(
          scenario
        )
      ).toBe("POST_QUANTUM");

    }
  );


  it("handles missing signature scheme", () => {

    expect(
      classifyHandshakeAuthentication(
        pqcCertificateScenario
      )
    ).toBe("UNKNOWN");

  });


  it("handles unknown signature scheme", () => {

    const scenario =
      createClassicalScenario();

    scenario.handshakeSignatureScheme =
      "unknown-signature";

    expect(
      classifyHandshakeAuthentication(
        scenario
      )
    ).toBe("UNKNOWN");

  });


  it("does not confuse ML-KEM with authentication", () => {

    const scenario =
      createClassicalScenario();

    scenario.handshakeSignatureScheme =
      "X25519MLKEM768";

    expect(
      classifyHandshakeAuthentication(
        scenario
      )
    ).toBe("UNKNOWN");

  });


  it("detects a classical key and PQC scheme mismatch", () => {

    const scenario =
      createClassicalScenario();

    scenario.handshakeSignatureScheme =
      "mldsa65";

    expect(
      classifyHandshakeAuthentication(
        scenario
      )
    ).toBe("UNKNOWN");

  });


  it("detects inconsistent ML-DSA parameter sets", () => {

    const scenario = createPQCScenario();

    scenario.handshakeSignatureScheme =
      "mldsa87";

    expect(
      classifyHandshakeAuthentication(
        scenario
      )
    ).toBe("UNKNOWN");

  });


  it("handles missing ML-DSA parameters", () => {

    const scenario = createPQCScenario();

    scenario.handshakeSignatureScheme =
      "mldsa65";

    scenario.chain[0].publicKey.parameterSet =
      null;

    expect(
      classifyHandshakeAuthentication(
        scenario
      )
    ).toBe("UNKNOWN");

  });


  it("handles missing leaf certificates", () => {

    const scenario =
      createClassicalScenario();

    scenario.chain = [];

    expect(
      classifyHandshakeAuthentication(
        scenario
      )
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// Certificate chain PQC tests
// ==========================================

describe("Certificate Chain PQC Classification", () => {

  it("classifies the classical chain", () => {

    expect(
      classifyChainAuthentication(
        modernECDSAScenario.chain
      )
    ).toBe("CLASSICAL_ONLY");

  });


  it("classifies the RSA chain", () => {

    expect(
      classifyChainAuthentication(
        modernRSAScenario.chain
      )
    ).toBe("CLASSICAL_ONLY");

  });


  it("classifies the PQC chain", () => {

    expect(
      classifyChainAuthentication(
        pqcCertificateScenario.chain
      )
    ).toBe("POST_QUANTUM");

  });


  it("does not describe mixed algorithms as hybrid", () => {

    const scenario = createPQCScenario();

    scenario.chain[0].signatureAlgorithm =
      "sha256WithRSAEncryption";

    expect(
      classifyChainAuthentication(
        scenario.chain
      )
    ).toBe("UNKNOWN");

  });


  it("handles an unknown CA public key", () => {

    const scenario = createPQCScenario();

    scenario.chain[1].publicKey.algorithm =
      "UNKNOWN";

    expect(
      classifyChainAuthentication(
        scenario.chain
      )
    ).toBe("UNKNOWN");

  });


  it("handles an unknown certificate signature", () => {

    const scenario = createPQCScenario();

    scenario.chain[0].signatureAlgorithm =
      "unknown-signature";

    expect(
      classifyChainAuthentication(
        scenario.chain
      )
    ).toBe("UNKNOWN");

  });


  it("excludes the trust anchor's own signature", () => {

    const scenario = createPQCScenario();

    scenario.chain[2].signatureAlgorithm =
      "unknown-signature";

    expect(
      classifyChainAuthentication(
        scenario.chain
      )
    ).toBe("POST_QUANTUM");

  });


  it("handles a missing root certificate", () => {

    const scenario = createPQCScenario();

    scenario.chain.pop();

    expect(
      classifyChainAuthentication(
        scenario.chain
      )
    ).toBe("UNKNOWN");

  });


  it("handles inconsistent issuer metadata", () => {

    const scenario = createPQCScenario();

    scenario.chain[0].issuer.distinguishedName =
      "CN=Unexpected CA";

    expect(
      classifyChainAuthentication(
        scenario.chain
      )
    ).toBe("UNKNOWN");

  });


  it("handles incorrect chain ordering", () => {

    const scenario = createPQCScenario();

    scenario.chain.reverse();

    expect(
      classifyChainAuthentication(
        scenario.chain
      )
    ).toBe("UNKNOWN");

  });


  it("handles an empty chain", () => {

    expect(
      classifyChainAuthentication([])
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// Combined PQC assessment tests
// ==========================================

describe("Combined Certificate PQC Assessment", () => {

  it("reports all classical authentication components", () => {

    const result = assessCertificatePQC(
      modernECDSAScenario
    );

    expect(result.leafPublicKey)
      .toBe("CLASSICAL_ONLY");

    expect(result.leafSignature)
      .toBe("CLASSICAL_ONLY");

    expect(result.chainAuthentication)
      .toBe("CLASSICAL_ONLY");

    expect(result.handshakeAuthentication)
      .toBe("CLASSICAL_ONLY");

  });


  it("separates PQC certificates from handshake authentication", () => {

    const result = assessCertificatePQC(
      pqcCertificateScenario
    );

    expect(result.leafPublicKey)
      .toBe("POST_QUANTUM");

    expect(result.leafSignature)
      .toBe("POST_QUANTUM");

    expect(result.chainAuthentication)
      .toBe("POST_QUANTUM");

    expect(result.handshakeAuthentication)
      .toBe("UNKNOWN");

  });


  it("recognizes four reported PQC components", () => {

    const scenario = createPQCScenario();

    scenario.handshakeSignatureScheme =
      "mldsa65";

    const result =
      assessCertificatePQC(scenario);

    expect(result.leafPublicKey)
      .toBe("POST_QUANTUM");

    expect(result.leafSignature)
      .toBe("POST_QUANTUM");

    expect(result.chainAuthentication)
      .toBe("POST_QUANTUM");

    expect(result.handshakeAuthentication)
      .toBe("POST_QUANTUM");

  });


  it("classifies weak legacy algorithms as classical", () => {

    const result = assessCertificatePQC(
      legacyCertificateScenario
    );

    expect(result.leafPublicKey)
      .toBe("CLASSICAL_ONLY");

    expect(result.leafSignature)
      .toBe("CLASSICAL_ONLY");

  });


  it("handles missing certificate metadata", () => {

    const scenario =
      createClassicalScenario();

    scenario.chain = [];

    const result =
      assessCertificatePQC(scenario);

    expect(result.leafPublicKey)
      .toBe("UNKNOWN");

    expect(result.leafSignature)
      .toBe("UNKNOWN");

    expect(result.chainAuthentication)
      .toBe("UNKNOWN");

    expect(result.handshakeAuthentication)
      .toBe("UNKNOWN");

  });


  it("does not modify the supplied scenario", () => {

    const scenario = createPQCScenario();

    const original =
      structuredClone(scenario);

    assessCertificatePQC(scenario);

    expect(scenario).toEqual(original);

  });

});


// ==========================================
// PQC finding tests
// ==========================================

describe("Certificate PQC Findings", () => {

  it("produces four findings", () => {

    expect(
      assessCertificatePQCFindings(
        modernECDSAScenario
      )
    ).toHaveLength(4);

  });


  it("reports classical algorithms as migration warnings", () => {

    const findings =
      assessCertificatePQCFindings(
        modernECDSAScenario
      );

    expect(
      findings.every(
        finding =>
          finding.status === "WARNING"
      )
    ).toBe(true);

  });


  it("preserves unknown handshake authentication", () => {

    const findings =
      assessCertificatePQCFindings(
        pqcCertificateScenario
      );

    expect(
      findings.filter(
        finding => finding.status === "PASS"
      )
    ).toHaveLength(3);

    expect(
      findings.filter(
        finding => finding.status === "UNKNOWN"
      )
    ).toHaveLength(1);

  });


  it("assigns unique finding identifiers", () => {

    const findings =
      assessCertificatePQCFindings(
        modernECDSAScenario
      );

    const ids = new Set(
      findings.map(finding => finding.id)
    );

    expect(ids.size).toBe(findings.length);

  });


  it("includes technical references", () => {

    const findings =
      assessCertificatePQCFindings(
        pqcCertificateScenario
      );

    expect(
      findings.every(
        finding =>
          finding.references.length > 0
      )
    ).toBe(true);

  });

});
