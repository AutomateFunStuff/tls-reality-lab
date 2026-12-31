
import { describe, it, expect } from "vitest";

import {
  cryptographicAlgorithms,
  findAlgorithm,
  getAlgorithmsByCategory,
  normalizeAlgorithmName,
} from "../data/cryptographicAlgorithms";


// ==========================================
// 1. Knowledge Base Integrity
// ==========================================

describe("Cryptographic Knowledge Base", () => {

  it("contains 32 cryptographic algorithms", () => {
    expect(cryptographicAlgorithms).toHaveLength(32);
  });

  it("contains unique algorithm IDs", () => {

    const ids = cryptographicAlgorithms.map(
      algorithm => algorithm.id
    );

    expect(new Set(ids).size).toBe(ids.length);

  });

  it("provides descriptions for every algorithm", () => {

    for (const algorithm of cryptographicAlgorithms) {
      expect(algorithm.description.trim().length)
        .toBeGreaterThan(0);
    }

  });

  it("provides recommendations for every algorithm", () => {

    for (const algorithm of cryptographicAlgorithms) {
      expect(algorithm.recommendation.trim().length)
        .toBeGreaterThan(0);
    }

  });

  it("provides technical references for every algorithm", () => {

    for (const algorithm of cryptographicAlgorithms) {

      expect(algorithm.references.length)
        .toBeGreaterThan(0);

      for (const reference of algorithm.references) {
        expect(reference.url).toMatch(/^https:\/\//);
      }

    }

  });

});


// ==========================================
// 2. Algorithm Categories
// ==========================================

describe("Algorithm Categories", () => {

  it("contains five protocol versions", () => {
    expect(getAlgorithmsByCategory("PROTOCOL"))
      .toHaveLength(5);
  });

  it("contains eleven cipher suites", () => {
    expect(getAlgorithmsByCategory("CIPHER_SUITE"))
      .toHaveLength(11);
  });

  it("contains eight key exchange groups", () => {
    expect(getAlgorithmsByCategory("KEY_EXCHANGE"))
      .toHaveLength(8);
  });

  it("contains eight signature schemes", () => {
    expect(getAlgorithmsByCategory("SIGNATURE_SCHEME"))
      .toHaveLength(8);
  });

});


// ==========================================
// 3. Protocol Security
// ==========================================

describe("Protocol Security Classification", () => {

  it("classifies TLS 1.3 as modern", () => {

    expect(
      findAlgorithm("PROTOCOL", "TLS 1.3")
        ?.classification
    ).toBe("MODERN");

  });

  it("classifies TLS 1.2 as acceptable", () => {

    expect(
      findAlgorithm("PROTOCOL", "TLS 1.2")
        ?.classification
    ).toBe("ACCEPTABLE");

  });

  it("classifies TLS 1.1 as deprecated", () => {

    expect(
      findAlgorithm("PROTOCOL", "TLS 1.1")
        ?.classification
    ).toBe("DEPRECATED");

  });

  it("classifies TLS 1.0 as deprecated", () => {

    expect(
      findAlgorithm("PROTOCOL", "TLS 1.0")
        ?.classification
    ).toBe("DEPRECATED");

  });

  it("classifies SSL 3.0 as insecure", () => {

    expect(
      findAlgorithm("PROTOCOL", "SSL 3.0")
        ?.classification
    ).toBe("INSECURE");

  });

});


// ==========================================
// 4. Cipher Suite Security
// ==========================================

describe("Cipher Suite Security", () => {

  it("recognizes AES-128-GCM as modern", () => {

    const algorithm = findAlgorithm(
      "CIPHER_SUITE",
      "TLS_AES_128_GCM_SHA256"
    );

    expect(algorithm?.classification)
      .toBe("MODERN");

    expect(algorithm?.authenticatedEncryption)
      .toBe(true);

    expect(algorithm?.keySizeBits)
      .toBe(128);

  });

  it("recognizes AES-256-GCM as modern", () => {

    const algorithm = findAlgorithm(
      "CIPHER_SUITE",
      "TLS_AES_256_GCM_SHA384"
    );

    expect(algorithm?.classification)
      .toBe("MODERN");

    expect(algorithm?.keySizeBits)
      .toBe(256);

    expect(algorithm?.hashSizeBits)
      .toBe(384);

  });

  it("recognizes ChaCha20-Poly1305", () => {

    expect(
      findAlgorithm(
        "CIPHER_SUITE",
        "TLS_CHACHA20_POLY1305_SHA256"
      )?.authenticatedEncryption
    ).toBe(true);

  });

  it("classifies RC4 as insecure", () => {

    expect(
      findAlgorithm(
        "CIPHER_SUITE",
        "TLS_RSA_WITH_RC4_128_SHA"
      )?.classification
    ).toBe("INSECURE");

  });

  it("classifies 3DES as deprecated", () => {

    expect(
      findAlgorithm(
        "CIPHER_SUITE",
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
      )?.classification
    ).toBe("DEPRECATED");

  });

  it("identifies static RSA without forward secrecy", () => {

    expect(
      findAlgorithm(
        "CIPHER_SUITE",
        "TLS_RSA_WITH_AES_128_GCM_SHA256"
      )?.forwardSecrecy
    ).toBe("NOT_SUPPORTED");

  });

  it("identifies ephemeral TLS 1.2 cipher suites", () => {

    expect(
      findAlgorithm(
        "CIPHER_SUITE",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
      )?.forwardSecrecy
    ).toBe("SUPPORTED");

  });

  it("does not infer forward secrecy from a TLS 1.3 cipher alone", () => {

    expect(
      findAlgorithm(
        "CIPHER_SUITE",
        "TLS_AES_128_GCM_SHA256"
      )?.forwardSecrecy
    ).toBe("NOT_APPLICABLE");

  });

});


// ==========================================
// 5. Post-Quantum Classification
// ==========================================

describe("Post-Quantum Classification", () => {

  it("classifies X25519 as classical", () => {

    expect(
      findAlgorithm("KEY_EXCHANGE", "X25519")
        ?.quantumClassification
    ).toBe("CLASSICAL");

  });

  it("classifies P-256 as classical", () => {

    expect(
      findAlgorithm("KEY_EXCHANGE", "secp256r1")
        ?.quantumClassification
    ).toBe("CLASSICAL");

  });

  it("classifies X25519MLKEM768 as hybrid PQC", () => {

    expect(
      findAlgorithm("KEY_EXCHANGE", "X25519MLKEM768")
        ?.quantumClassification
    ).toBe("HYBRID_PQC");

  });

  it("classifies P-256 ML-KEM-768 as hybrid PQC", () => {

    expect(
      findAlgorithm("KEY_EXCHANGE", "SecP256r1MLKEM768")
        ?.quantumClassification
    ).toBe("HYBRID_PQC");

  });

  it("classifies P-384 ML-KEM-1024 as hybrid PQC", () => {

    expect(
      findAlgorithm("KEY_EXCHANGE", "SecP384r1MLKEM1024")
        ?.quantumClassification
    ).toBe("HYBRID_PQC");

  });

  it("classifies RSA-PSS authentication as classical", () => {

    expect(
      findAlgorithm(
        "SIGNATURE_SCHEME",
        "rsa_pss_rsae_sha256"
      )?.quantumClassification
    ).toBe("CLASSICAL");

  });

  it("classifies ECDSA authentication as classical", () => {

    expect(
      findAlgorithm(
        "SIGNATURE_SCHEME",
        "ecdsa_secp256r1_sha256"
      )?.quantumClassification
    ).toBe("CLASSICAL");

  });

});


// ==========================================
// 6. Algorithm Lookup and Aliases
// ==========================================

describe("Algorithm Lookup", () => {

  it("normalizes case and whitespace", () => {

    expect(
      normalizeAlgorithmName("  X25519  ")
    ).toBe("x25519");

  });

  it("supports case-insensitive lookup", () => {

    expect(
      findAlgorithm("KEY_EXCHANGE", "x25519")?.id
    ).toBe("x25519");

  });

  it("supports TLS protocol aliases", () => {

    expect(
      findAlgorithm("PROTOCOL", "TLSv1.3")?.id
    ).toBe("tls13");

  });

  it("supports OpenSSL cipher aliases", () => {

    expect(
      findAlgorithm(
        "CIPHER_SUITE",
        "ECDHE-RSA-AES128-GCM-SHA256"
      )?.name
    ).toBe(
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    );

  });

  it("supports elliptic curve aliases", () => {

    expect(
      findAlgorithm("KEY_EXCHANGE", "prime256v1")?.id
    ).toBe("secp256r1");

  });

  it("does not classify unknown algorithms", () => {

    expect(
      findAlgorithm("KEY_EXCHANGE", "UNKNOWN_GROUP")
    ).toBeUndefined();

  });

  it("does not match algorithms from incorrect categories", () => {

    expect(
      findAlgorithm("CIPHER_SUITE", "X25519")
    ).toBeUndefined();

  });

  it("does not match empty algorithm names", () => {

    expect(
      findAlgorithm("PROTOCOL", "")
    ).toBeUndefined();

  });

});
