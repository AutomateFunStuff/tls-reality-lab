
import { describe, expect, it } from "vitest";

import {
  modernECDSAScenario,
  modernRSAScenario,
  legacyCertificateScenario,
  pqcCertificateScenario,
} from "../data/certificateScenarios";

import {
  assessCertificatePublicKey,
  assessCertificateSignature,
  classifyPublicKeyPQC,
  classifySignaturePQC,
  assessChainCryptography,
} from "../services/certificateCryptoEngine";


function createLeaf() {

  return structuredClone(
    modernECDSAScenario.chain[0]
  );

}


// ==========================================
// Public key tests
// ==========================================

describe("Certificate Public Key Assessment", () => {

  it("accepts ECDSA P-256", () => {

    expect(
      assessCertificatePublicKey(createLeaf()).status
    ).toBe("PASS");

  });


  it("accepts RSA 2048", () => {

    expect(
      assessCertificatePublicKey(
        modernRSAScenario.chain[0]
      ).status
    ).toBe("PASS");

  });


  it("rejects RSA 1024", () => {

    expect(
      assessCertificatePublicKey(
        legacyCertificateScenario.chain[0]
      ).status
    ).toBe("FAIL");

  });


  it.each([3072, 4096])(
    "accepts RSA %i",
    sizeBits => {

      const certificate = createLeaf();

      certificate.publicKey = {
        algorithm: "RSA",
        sizeBits,
        curve: null,
        parameterSet: null,
      };

      expect(
        assessCertificatePublicKey(certificate).status
      ).toBe("PASS");

    }
  );


  it("handles missing RSA size", () => {

    const certificate = createLeaf();

    certificate.publicKey = {
      algorithm: "RSA",
      sizeBits: null,
      curve: null,
      parameterSet: null,
    };

    expect(
      assessCertificatePublicKey(certificate).status
    ).toBe("UNKNOWN");

  });


  it("handles invalid RSA size", () => {

    const certificate = createLeaf();

    certificate.publicKey = {
      algorithm: "RSA",
      sizeBits: -2048,
      curve: null,
      parameterSet: null,
    };

    expect(
      assessCertificatePublicKey(certificate).status
    ).toBe("UNKNOWN");

  });


  it.each([
    ["secp384r1", 384],
    ["secp521r1", 521],
    ["prime256v1", 256],
  ] as const)(
    "accepts curve %s",
    (curve, sizeBits) => {

      const certificate = createLeaf();

      certificate.publicKey.curve = curve;

      certificate.publicKey.sizeBits = sizeBits;

      expect(
        assessCertificatePublicKey(certificate).status
      ).toBe("PASS");

    }
  );


  it("handles unknown curves", () => {

    const certificate = createLeaf();

    certificate.publicKey.curve =
      "unknown-curve";

    expect(
      assessCertificatePublicKey(certificate).status
    ).toBe("UNKNOWN");

  });


  it("detects inconsistent curve size", () => {

    const certificate = createLeaf();

    certificate.publicKey.sizeBits = 384;

    expect(
      assessCertificatePublicKey(certificate).status
    ).toBe("UNKNOWN");

  });


  it.each([
    "ED25519",
    "ED448",
  ] as const)(
    "recognizes %s",
    algorithm => {

      const certificate = createLeaf();

      certificate.publicKey = {
        algorithm,
        sizeBits: null,
        curve: null,
        parameterSet: null,
      };

      expect(
        assessCertificatePublicKey(certificate).status
      ).toBe("PASS");

    }
  );


  it.each([
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
  ] as const)(
    "recognizes %s",
    algorithm => {

      const certificate = createLeaf();

      certificate.publicKey = {
        algorithm,
        sizeBits: null,
        curve: null,
        parameterSet: algorithm,
      };

      expect(
        assessCertificatePublicKey(certificate).status
      ).toBe("PASS");

    }
  );


  it("handles missing ML-DSA parameters", () => {

    const certificate =
      structuredClone(
        pqcCertificateScenario.chain[0]
      );

    certificate.publicKey.parameterSet = null;

    expect(
      assessCertificatePublicKey(certificate).status
    ).toBe("UNKNOWN");

  });


  it("handles unknown public key algorithms", () => {

    const certificate = createLeaf();

    certificate.publicKey.algorithm = "UNKNOWN";

    expect(
      assessCertificatePublicKey(certificate).status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// Certificate signature tests
// ==========================================

describe("Certificate Signature Assessment", () => {

  it.each([

    "sha256WithRSAEncryption",
    "sha384WithRSAEncryption",
    "sha512WithRSAEncryption",
    "ecdsa-with-SHA256",
    "ecdsa-with-SHA384",
    "ecdsa-with-SHA512",
    "Ed25519",
    "Ed448",

  ])(
    "accepts %s",
    signatureAlgorithm => {

      const certificate = createLeaf();

      certificate.signatureAlgorithm =
        signatureAlgorithm;

      expect(
        assessCertificateSignature(certificate).status
      ).toBe("PASS");

    }
  );


  it.each([

    "sha1WithRSAEncryption",
    "ecdsa-with-SHA1",
    "md5WithRSAEncryption",
    "md2WithRSAEncryption",

  ])(
    "rejects %s",
    signatureAlgorithm => {

      const certificate = createLeaf();

      certificate.signatureAlgorithm =
        signatureAlgorithm;

      expect(
        assessCertificateSignature(certificate).status
      ).toBe("FAIL");

    }
  );


  it("requires RSA-PSS parameter metadata", () => {

    const certificate = createLeaf();

    certificate.signatureAlgorithm =
      "rsassaPss";

    expect(
      assessCertificateSignature(certificate).status
    ).toBe("UNKNOWN");

  });


  it.each([

    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",

  ])(
    "recognizes signature %s",
    signatureAlgorithm => {

      const certificate = createLeaf();

      certificate.signatureAlgorithm =
        signatureAlgorithm;

      expect(
        assessCertificateSignature(certificate).status
      ).toBe("PASS");

    }
  );


  it("handles unknown signatures", () => {

    const certificate = createLeaf();

    certificate.signatureAlgorithm =
      "unknown-signature";

    expect(
      assessCertificateSignature(certificate).status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// PQC classification tests
// ==========================================

describe("Certificate PQC Classification", () => {

  it("classifies ECDSA as classical", () => {

    expect(
      classifyPublicKeyPQC(createLeaf())
    ).toBe("CLASSICAL_ONLY");

  });


  it("classifies RSA as classical", () => {

    expect(
      classifyPublicKeyPQC(
        modernRSAScenario.chain[0]
      )
    ).toBe("CLASSICAL_ONLY");

  });


  it("classifies ML-DSA public keys as PQC", () => {

    expect(
      classifyPublicKeyPQC(
        pqcCertificateScenario.chain[0]
      )
    ).toBe("POST_QUANTUM");

  });


  it("classifies RSA signatures as classical", () => {

    expect(
      classifySignaturePQC(
        "sha256WithRSAEncryption"
      )
    ).toBe("CLASSICAL_ONLY");

  });


  it("classifies ML-DSA signatures as PQC", () => {

    expect(
      classifySignaturePQC("ML-DSA-65")
    ).toBe("POST_QUANTUM");

  });


  it("handles unknown signature classification", () => {

    expect(
      classifySignaturePQC("unknown")
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// Chain cryptography tests
// ==========================================

describe("Certificate Chain Cryptography", () => {

  it("produces two findings per certificate", () => {

    const findings = assessChainCryptography(
      modernECDSAScenario.chain
    );

    expect(findings).toHaveLength(6);

  });


  it("passes the modern baseline chain", () => {

    const findings = assessChainCryptography(
      modernECDSAScenario.chain
    );

    expect(
      findings.every(
        finding => finding.status === "PASS"
      )
    ).toBe(true);

  });


  it("detects weak legacy certificate metadata", () => {

    const findings = assessChainCryptography(
      legacyCertificateScenario.chain
    );

    expect(
      findings.filter(
        finding => finding.status === "FAIL"
      )
    ).toHaveLength(2);

  });


  it("handles an empty certificate chain", () => {

    expect(
      assessChainCryptography([])
    ).toEqual([]);

  });


  it("does not modify the certificate chain", () => {

    const chain =
      structuredClone(modernECDSAScenario.chain);

    const original =
      structuredClone(chain);

    assessChainCryptography(chain);

    expect(chain).toEqual(original);

  });

});
