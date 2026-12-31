import { describe, it, expect } from "vitest";

import {
  normalizePQCAlgorithmName,
  getPQCAlgorithms,
  findPQCAlgorithm,
  getPQCAlgorithmsByFamily,
  getPQCAlgorithmsByPurpose,
  classifyPQCAlgorithm,
  getPQCTLSBindings,
  findPQCTLSBinding,
  findPQCTLSBindingByCodePoint,
  getPQCAlgorithmComponents,
} from "../data/pqcAlgorithms";


// ==========================================
// 1. Registry Integrity - 10 tests
// ==========================================

describe("PQC Registry Integrity", () => {

  it("contains 33 algorithm definitions", () => {
    expect(getPQCAlgorithms()).toHaveLength(33);
  });

  it("contains unique algorithm IDs", () => {

    const algorithms = getPQCAlgorithms();

    expect(
      new Set(algorithms.map(item => item.id)).size
    ).toBe(algorithms.length);

  });

  it("contains 25 TLS bindings", () => {
    expect(getPQCTLSBindings()).toHaveLength(25);
  });

  it("contains unique binding IDs", () => {

    const bindings = getPQCTLSBindings();

    expect(
      new Set(bindings.map(item => item.id)).size
    ).toBe(bindings.length);

  });

  it("resolves every TLS binding algorithm", () => {

    for (const binding of getPQCTLSBindings()) {

      expect(
        findPQCAlgorithm(binding.algorithmId)
      ).toBeDefined();

    }

  });

  it("contains unique code points per namespace", () => {

    const bindings = getPQCTLSBindings();

    const keys = bindings.map(
      item =>
        `${item.identifierType}:${item.codePoint}`
    );

    expect(new Set(keys).size).toBe(keys.length);

  });

  it("contains references for every algorithm", () => {

    expect(
      getPQCAlgorithms().every(
        item => item.references.length > 0
      )
    ).toBe(true);

  });

  it("contains references for every binding", () => {

    expect(
      getPQCTLSBindings().every(
        item => item.references.length > 0
      )
    ).toBe(true);

  });

  it("resolves all hybrid components", () => {

    for (
      const algorithm of
      getPQCAlgorithmsByFamily("HYBRID")
    ) {

      for (const component of algorithm.components) {

        expect(
          findPQCAlgorithm(component)
        ).toBeDefined();

      }

    }

  });

  it("does not assign NIST categories to classical algorithms", () => {

    expect(
      getPQCAlgorithms()
        .filter(item => item.classification === "CLASSICAL")
        .every(item => item.nistSecurityCategory === null)
    ).toBe(true);

  });

});


// ==========================================
// 2. NIST Parameter Sets - 6 tests
// ==========================================

describe("NIST Parameter Sets", () => {

  it.each([
    ["ML-KEM-512", 1],
    ["ML-KEM-768", 3],
    ["ML-KEM-1024", 5],
    ["ML-DSA-44", 2],
    ["ML-DSA-65", 3],
    ["ML-DSA-87", 5],
  ])(
    "%s has security category %s",
    (name, category) => {

      const algorithm =
        findPQCAlgorithm(String(name));

      expect(algorithm?.nistSecurityCategory)
        .toBe(category);

      expect(algorithm?.classification)
        .toBe("POST_QUANTUM");

      expect(algorithm?.standardizationStatus)
        .toBe("STANDARDIZED");

    }
  );

});


// ==========================================
// 3. SLH-DSA Parameter Sets - 4 tests
// ==========================================

describe("SLH-DSA Parameter Sets", () => {

  it("contains all 12 parameter sets", () => {

    expect(
      getPQCAlgorithmsByFamily("SLH_DSA")
    ).toHaveLength(12);

  });

  it.each([
    [128, 1],
    [192, 3],
    [256, 5],
  ])(
    "assigns correct category for %s",
    (parameter, category) => {

      for (const hash of ["SHA2", "SHAKE"]) {

        for (const variant of ["s", "f"]) {

          expect(
            findPQCAlgorithm(
              `SLH-DSA-${hash}-${parameter}${variant}`
            )?.nistSecurityCategory
          ).toBe(category);

        }

      }

    }
  );

});


// ==========================================
// 4. Algorithm Classification - 10 tests
// ==========================================

describe("Algorithm Classification", () => {

  it.each([
    ["X25519", "CLASSICAL"],
    ["P-256", "CLASSICAL"],
    ["rsa_pss_rsae_sha256", "CLASSICAL"],
    ["ecdsa_secp256r1_sha256", "CLASSICAL"],
    ["MLKEM768", "POST_QUANTUM"],
    ["ML-DSA-65", "POST_QUANTUM"],
    ["SLH-DSA-SHAKE-256f", "POST_QUANTUM"],
    ["X25519MLKEM768", "HYBRID"],
    ["X25519Kyber768Draft00", "UNKNOWN"],
    ["unknown-algorithm", "UNKNOWN"],
  ])(
    "classifies %s as %s",
    (name, expected) => {

      expect(
        classifyPQCAlgorithm(name)
      ).toBe(expected);

    }
  );

});


// ==========================================
// 5. TLS Binding Code Points - 6 tests
// ==========================================

describe("PQC TLS Binding Code Points", () => {

  it.each([
    ["MLKEM512", 512],
    ["MLKEM768", 513],
    ["MLKEM1024", 514],
    ["SecP256r1MLKEM768", 4587],
    ["X25519MLKEM768", 4588],
    ["SecP384r1MLKEM1024", 4589],
  ])(
    "%s resolves to %s",
    (identifier, codePoint) => {

      expect(
        findPQCTLSBinding(
          String(identifier),
          "SUPPORTED_GROUP"
        )?.codePoint
      ).toBe(codePoint);

      expect(
        findPQCTLSBindingByCodePoint(
          Number(codePoint),
          "SUPPORTED_GROUP"
        )?.identifier
      ).toBe(identifier);

    }
  );

});


// ==========================================
// 6. Lookup and Purpose Validation - 8 tests
// ==========================================

describe("Registry Lookup Validation", () => {

  it("normalizes case and surrounding whitespace", () => {

    expect(
      normalizePQCAlgorithmName("  ML-KEM-768  ")
    ).toBe("ml-kem-768");

  });

  it("rejects empty algorithm identifiers", () => {

    expect(findPQCAlgorithm("   "))
      .toBeUndefined();

  });

  it("does not classify arbitrary substrings", () => {

    expect(
      classifyPQCAlgorithm("fake-ML-KEM-768")
    ).toBe("UNKNOWN");

  });

  it("rejects ML-KEM as a signature algorithm", () => {

    expect(
      findPQCAlgorithm(
        "ML-KEM-768",
        "DIGITAL_SIGNATURE"
      )
    ).toBeUndefined();

  });

  it("rejects ML-DSA as a key establishment algorithm", () => {

    expect(
      findPQCAlgorithm(
        "ML-DSA-65",
        "KEY_ESTABLISHMENT"
      )
    ).toBeUndefined();

  });

  it("contains 12 key establishment definitions", () => {

    expect(
      getPQCAlgorithmsByPurpose("KEY_ESTABLISHMENT")
    ).toHaveLength(12);

  });

  it("contains 21 signature definitions", () => {

    expect(
      getPQCAlgorithmsByPurpose("DIGITAL_SIGNATURE")
    ).toHaveLength(21);

  });

  it("keeps TLS identifier namespaces separate", () => {

    expect(
      findPQCTLSBindingByCodePoint(
        4588,
        "SIGNATURE_SCHEME"
      )
    ).toBeUndefined();

    expect(
      findPQCTLSBindingByCodePoint(
        0x0804,
        "SIGNATURE_SCHEME"
      )?.identifier
    ).toBe("rsa_pss_rsae_sha256");

  });

});


// ==========================================
// 7. Isolation and Hybrid Metadata - 6 tests
// ==========================================

describe("Registry Isolation", () => {

  it("isolates algorithm registry results", () => {

    const algorithms = getPQCAlgorithms();

    algorithms[0].name = "Modified";

    expect(getPQCAlgorithms()[0].name)
      .not.toBe("Modified");

  });

  it("isolates TLS binding results", () => {

    const bindings = getPQCTLSBindings();

    bindings[0].identifier = "Modified";

    expect(getPQCTLSBindings()[0].identifier)
      .not.toBe("Modified");

  });

  it("isolates individual algorithm references", () => {

    const algorithm =
      findPQCAlgorithm("ML-KEM-768")!;

    algorithm.references.length = 0;

    expect(
      findPQCAlgorithm("ML-KEM-768")
        ?.references.length
    ).toBeGreaterThan(0);

  });

  it("resolves classical and PQC hybrid components", () => {

    const components =
      getPQCAlgorithmComponents("X25519MLKEM768");

    expect(
      components.map(item => item.classification)
    ).toEqual(["CLASSICAL", "POST_QUANTUM"]);

  });

  it("does not assign a single NIST category to hybrids", () => {

    expect(
      findPQCAlgorithm("X25519MLKEM768")
        ?.nistSecurityCategory
    ).toBeNull();

  });

  it("rejects invalid TLS code points", () => {

    for (const code of [-1, 65536, 1.5, NaN]) {

      expect(
        findPQCTLSBindingByCodePoint(
          code,
          "SUPPORTED_GROUP"
        )
      ).toBeUndefined();

    }

  });

});
