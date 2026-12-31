import { describe, it, expect } from "vitest";

import {
  classifyCertificatePublicKey,
  classifyCertificateSignature,
} from "../services/pqcCertificateAlgorithmEngine";


// ==========================================
// 1. Classical Public Keys - 6 tests
// ==========================================

describe("Classical Certificate Public Keys", () => {

  it.each([2048, 3072, 4096])(

    "recognizes RSA %s",

    size => {

      const result =
        classifyCertificatePublicKey(
          `RSA ${size}`
        );

      expect(result.family).toBe("RSA");

      expect(result.classification)
        .toBe("CLASSICAL");

      expect(result.keySize).toBe(size);

      expect(result.recognized).toBe(true);

    }

  );

  it("recognizes RSA with unknown key size", () => {

    const result =
      classifyCertificatePublicKey("RSA");

    expect(result.classification)
      .toBe("CLASSICAL");

    expect(result.keySize).toBeNull();

  });

  it("recognizes ECDSA curve metadata", () => {

    const result =
      classifyCertificatePublicKey(
        "ECDSA P-256"
      );

    expect(result.family).toBe("ECDSA");

    expect(result.classification)
      .toBe("CLASSICAL");

    expect(result.parameterSet)
      .toBe("P-256");

  });

  it("recognizes Edwards curve metadata", () => {

    for (const name of ["Ed25519", "Ed448"]) {

      const result =
        classifyCertificatePublicKey(name);

      expect(result.family).toBe("EDDSA");

      expect(result.classification)
        .toBe("CLASSICAL");

    }

  });

});


// ==========================================
// 2. PQC Public Keys - 4 tests
// ==========================================

describe("PQC Certificate Public Keys", () => {

  it.each([44, 65, 87])(

    "recognizes ML-DSA-%s",

    parameter => {

      const result =
        classifyCertificatePublicKey(
          `ML-DSA-${parameter}`
        );

      expect(result.family).toBe("ML_DSA");

      expect(result.classification)
        .toBe("POST_QUANTUM");

      expect(result.parameterSet)
        .toBe(`ML-DSA-${parameter}`);

      expect(result.recognized).toBe(true);

    }

  );

  it("recognizes SLH-DSA public keys", () => {

    const result =
      classifyCertificatePublicKey(
        "SLH-DSA-SHA2-256s"
      );

    expect(result.family).toBe("SLH_DSA");

    expect(result.classification)
      .toBe("POST_QUANTUM");

  });

});


// ==========================================
// 3. Invalid and Unknown Metadata - 6 tests
// ==========================================

describe("Certificate Algorithm Safety", () => {

  it("preserves missing metadata", () => {

    const result =
      classifyCertificatePublicKey(null);

    expect(result.classification)
      .toBe("UNKNOWN");

    expect(result.recognized).toBe(false);

  });

  it("rejects empty identifiers", () => {

    expect(
      classifyCertificatePublicKey("  ")
        .classification
    ).toBe("UNKNOWN");

  });

  it("rejects ML-KEM authentication keys", () => {

    expect(
      classifyCertificatePublicKey(
        "ML-KEM-768"
      ).classification
    ).toBe("UNKNOWN");

  });

  it("rejects hybrid key establishment groups", () => {

    expect(
      classifyCertificatePublicKey(
        "X25519MLKEM768"
      ).classification
    ).toBe("UNKNOWN");

  });

  it("rejects unsupported public key identifiers", () => {

    for (const name of [

      "fake-RSA 2048",

      "rsa_pss_rsae_sha256",

      "ML-DSA-999",

      "constructor",

      "RSA -2048",

    ]) {

      expect(
        classifyCertificatePublicKey(name)
          .classification
      ).toBe("UNKNOWN");

    }

  });

  it("normalizes case and whitespace", () => {

    expect(
      classifyCertificatePublicKey(
        "  ml-dsa-65  "
      ).parameterSet
    ).toBe("ML-DSA-65");

    expect(
      classifyCertificatePublicKey(
        "Elliptic Curve P-256"
      ).family
    ).toBe("ECDSA");

  });

});


// ==========================================
// 4. Certificate Signatures - 4 tests
// ==========================================

describe("Certificate Signature Classification", () => {

  it("recognizes classical RSA certificate signatures", () => {

    expect(
      classifyCertificateSignature(
        "sha256WithRSAEncryption"
      )
    ).toBe("CLASSICAL");

  });

  it("recognizes classical ECDSA signatures", () => {

    expect(
      classifyCertificateSignature(
        "ecdsa-with-SHA256"
      )
    ).toBe("CLASSICAL");

  });

  it("recognizes PQC certificate signatures", () => {

    expect(
      classifyCertificateSignature(
        "ML-DSA-65"
      )
    ).toBe("POST_QUANTUM");

  });

  it("preserves unsupported signature metadata", () => {

    for (const name of [

      null,

      "",

      "ML-KEM-768",

      "unknown-signature",

    ]) {

      expect(
        classifyCertificateSignature(name)
      ).toBe("UNKNOWN");

    }

  });

});
