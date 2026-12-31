
import { describe, it, expect } from "vitest";

import {
  assessSecurity,
  assessAlgorithm,
  assessPQC,
  assessForwardSecrecy,
  assessHandshakeSecurity,
  extractSecurityMetadata,
  summarizeFindings,
} from "../services/securityAssessmentEngine";

import type {
  SecurityAssessmentInput,
  SecurityAssessmentResult,
} from "../types/securityAssessment";

import { tls13Handshake } from "../data/tls13Handshake";


// ==========================================
// Test metadata
// ==========================================

function createInput(
  overrides: Partial<SecurityAssessmentInput> = {}
): SecurityAssessmentInput {

  return {
    source: "SIMULATED",
    protocol: "TLS 1.3",
    cipherSuite: "TLS_AES_128_GCM_SHA256",
    keyExchangeGroup: "X25519",
    signatureScheme: "ecdsa_secp256r1_sha256",
    alpn: "h2",
    ...overrides,
  };

}


function getFinding(
  result: SecurityAssessmentResult,
  id: string
) {

  const finding = result.findings.find(
    item => item.id === id
  );

  if (!finding) {
    throw new Error(`Finding not found: ${id}`);
  }

  return finding;

}


// ==========================================
// 1. Baseline TLS 1.3 assessment
// ==========================================

describe("TLS 1.3 Baseline Assessment", () => {

  it("produces eight security findings", () => {

    const result = assessSecurity(createInput());

    expect(result.findings).toHaveLength(8);

  });

  it("produces five passes and three warnings", () => {

    const result = assessSecurity(createInput());

    expect(result.summary.passed).toBe(5);
    expect(result.summary.warnings).toBe(3);
    expect(result.summary.failed).toBe(0);
    expect(result.summary.unknown).toBe(0);

  });

  it("returns warning as the overall status", () => {

    expect(
      assessSecurity(createInput()).overallStatus
    ).toBe("WARNING");

  });

  it("preserves the simulated source", () => {

    expect(
      assessSecurity(createInput()).source
    ).toBe("SIMULATED");

  });

  it("preserves observed source metadata", () => {

    const result = assessSecurity(
      createInput({ source: "OBSERVED" })
    );

    expect(result.source).toBe("OBSERVED");

  });

});


// ==========================================
// 2. Protocol security
// ==========================================

describe("Protocol Security Rules", () => {

  it("passes TLS 1.3", () => {

    expect(
      assessAlgorithm(
        "PROTOCOL",
        "TLS 1.3",
        "Protocol"
      ).status
    ).toBe("PASS");

  });

  it("passes TLS 1.2 at protocol level", () => {

    expect(
      assessAlgorithm(
        "PROTOCOL",
        "TLS 1.2",
        "Protocol"
      ).status
    ).toBe("PASS");

  });

  it("fails TLS 1.1", () => {

    expect(
      assessAlgorithm(
        "PROTOCOL",
        "TLS 1.1",
        "Protocol"
      ).status
    ).toBe("FAIL");

  });

  it("fails TLS 1.0", () => {

    expect(
      assessAlgorithm(
        "PROTOCOL",
        "TLS 1.0",
        "Protocol"
      ).status
    ).toBe("FAIL");

  });

  it("fails SSL 3.0", () => {

    expect(
      assessAlgorithm(
        "PROTOCOL",
        "SSL 3.0",
        "Protocol"
      ).status
    ).toBe("FAIL");

  });

});


// ==========================================
// 3. Cipher suite security
// ==========================================

describe("Cipher Suite Security Rules", () => {

  it("passes AES-128-GCM", () => {

    expect(
      getFinding(
        assessSecurity(createInput()),
        "cipher_suite"
      ).status
    ).toBe("PASS");

  });

  it("passes AES-256-GCM", () => {

    const result = assessSecurity(
      createInput({
        cipherSuite: "TLS_AES_256_GCM_SHA384",
      })
    );

    expect(
      getFinding(result, "cipher_suite").status
    ).toBe("PASS");

  });

  it("passes ChaCha20-Poly1305", () => {

    const result = assessSecurity(
      createInput({
        cipherSuite:
          "TLS_CHACHA20_POLY1305_SHA256",
      })
    );

    expect(
      getFinding(result, "cipher_suite").status
    ).toBe("PASS");

  });

  it("fails RC4 cipher suites", () => {

    expect(
      assessAlgorithm(
        "CIPHER_SUITE",
        "TLS_RSA_WITH_RC4_128_SHA",
        "Cipher"
      ).status
    ).toBe("FAIL");

  });

  it("fails 3DES cipher suites", () => {

    expect(
      assessAlgorithm(
        "CIPHER_SUITE",
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        "Cipher"
      ).status
    ).toBe("FAIL");

  });

  it("warns about legacy CBC cipher suites", () => {

    expect(
      assessAlgorithm(
        "CIPHER_SUITE",
        "TLS_RSA_WITH_AES_128_CBC_SHA",
        "Cipher"
      ).status
    ).toBe("WARNING");

  });

  it("recognizes OpenSSL cipher aliases", () => {

    expect(
      assessAlgorithm(
        "CIPHER_SUITE",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "Cipher"
      ).status
    ).toBe("PASS");

  });

});


// ==========================================
// 4. AEAD record protection
// ==========================================

describe("AEAD Record Protection", () => {

  it("passes modern AEAD cipher suites", () => {

    const result = assessSecurity(createInput());

    expect(
      getFinding(
        result,
        "authenticated-encryption"
      ).status
    ).toBe("PASS");

  });

  it("warns about non-AEAD CBC protection", () => {

    const result = assessSecurity(
      createInput({
        protocol: "TLS 1.2",
        cipherSuite:
          "TLS_RSA_WITH_AES_128_CBC_SHA",
        keyExchangeGroup: null,
        signatureScheme: null,
      })
    );

    expect(
      getFinding(
        result,
        "authenticated-encryption"
      ).status
    ).toBe("WARNING");

  });

  it("returns unknown for an unrecognized cipher", () => {

    const result = assessSecurity(
      createInput({
        cipherSuite: "UNKNOWN_CIPHER",
      })
    );

    expect(
      getFinding(
        result,
        "authenticated-encryption"
      ).status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 5. Forward secrecy
// ==========================================

describe("Forward Secrecy Assessment", () => {

  it("classifies TLS 1.3 X25519 as conditional", () => {

    expect(
      assessForwardSecrecy(createInput())
    ).toBe("CONDITIONAL");

  });

  it("classifies hybrid ML-KEM as conditional", () => {

    expect(
      assessForwardSecrecy(
        createInput({
          keyExchangeGroup: "X25519MLKEM768",
        })
      )
    ).toBe("CONDITIONAL");

  });

  it("detects static RSA without forward secrecy", () => {

    expect(
      assessForwardSecrecy(
        createInput({
          protocol: "TLS 1.2",
          cipherSuite:
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
          keyExchangeGroup: null,
        })
      )
    ).toBe("NOT_SUPPORTED");

  });

  it("recognizes conditional TLS 1.2 ECDHE", () => {

    expect(
      assessForwardSecrecy(
        createInput({
          protocol: "TLS 1.2",
          cipherSuite:
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        })
      )
    ).toBe("CONDITIONAL");

  });

  it("returns unknown when the group is missing", () => {

    expect(
      assessForwardSecrecy(
        createInput({
          keyExchangeGroup: null,
        })
      )
    ).toBe("UNKNOWN");

  });

  it("returns unknown for incompatible protocol and cipher", () => {

    expect(
      assessForwardSecrecy(
        createInput({
          protocol: "TLS 1.2",
        })
      )
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 6. PQC and HNDL assessment
// ==========================================

describe("PQC and HNDL Assessment", () => {

  it("identifies classical key establishment", () => {

    expect(
      assessPQC(createInput()).keyEstablishment
    ).toBe("CLASSICAL_ONLY");

  });

  it("identifies classical authentication", () => {

    expect(
      assessPQC(createInput()).authentication
    ).toBe("CLASSICAL_ONLY");

  });

  it("identifies potential HNDL exposure", () => {

    expect(
      assessPQC(createInput()).hndlExposure
    ).toBe("POTENTIAL_EXPOSURE");

  });

  it("recognizes X25519MLKEM768 as hybrid", () => {

    expect(
      assessPQC(
        createInput({
          keyExchangeGroup: "X25519MLKEM768",
        })
      ).keyEstablishment
    ).toBe("HYBRID");

  });

  it("recognizes P-256 ML-KEM-768 as hybrid", () => {

    expect(
      assessPQC(
        createInput({
          keyExchangeGroup: "SecP256r1MLKEM768",
        })
      ).keyEstablishment
    ).toBe("HYBRID");

  });

  it("recognizes P-384 ML-KEM-1024 as hybrid", () => {

    expect(
      assessPQC(
        createInput({
          keyExchangeGroup: "SecP384r1MLKEM1024",
        })
      ).keyEstablishment
    ).toBe("HYBRID");

  });

  it("identifies hybrid HNDL mitigation by design", () => {

    expect(
      assessPQC(
        createInput({
          keyExchangeGroup: "X25519MLKEM768",
        })
      ).hndlExposure
    ).toBe("MITIGATED_BY_HYBRID");

  });

  it("does not confuse hybrid exchange with PQC authentication", () => {

    const result = assessPQC(
      createInput({
        keyExchangeGroup: "X25519MLKEM768",
      })
    );

    expect(result.keyEstablishment).toBe("HYBRID");

    expect(result.authentication)
      .toBe("CLASSICAL_ONLY");

  });

  it("does not infer hybrid support from an unknown group", () => {

    const result = assessPQC(
      createInput({
        keyExchangeGroup: "UNKNOWN_MLKEM_GROUP",
      })
    );

    expect(result.keyEstablishment).toBe("UNKNOWN");
    expect(result.hndlExposure).toBe("UNKNOWN");

  });

  it("returns unknown when protocol metadata is missing", () => {

    expect(
      assessPQC(
        createInput({
          protocol: null,
        })
      ).keyEstablishment
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 7. Compatibility assessment
// ==========================================

describe("Protocol Compatibility", () => {

  it("rejects TLS 1.3 with a TLS 1.2 cipher", () => {

    const result = assessSecurity(
      createInput({
        cipherSuite:
          "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
      })
    );

    expect(
      getFinding(
        result,
        "protocol-cipher-compatibility"
      ).status
    ).toBe("FAIL");

    expect(result.overallStatus).toBe("FAIL");

  });

  it("rejects TLS 1.2 with a TLS 1.3 cipher", () => {

    const result = assessSecurity(
      createInput({
        protocol: "TLS 1.2",
      })
    );

    expect(
      getFinding(
        result,
        "protocol-cipher-compatibility"
      ).status
    ).toBe("FAIL");

  });

  it("rejects RSA PKCS1 CertificateVerify in TLS 1.3", () => {

    const result = assessSecurity(
      createInput({
        signatureScheme: "rsa_pkcs1_sha256",
      })
    );

    expect(
      getFinding(
        result,
        "tls13-signature-compatibility"
      ).status
    ).toBe("FAIL");

  });

  it("accepts RSA-PSS at the TLS 1.3 scheme level", () => {

    const result = assessSecurity(
      createInput({
        signatureScheme: "rsa_pss_rsae_sha256",
      })
    );

    expect(
      result.findings.some(
        finding =>
          finding.id ===
          "tls13-signature-compatibility"
      )
    ).toBe(false);

  });

});


// ==========================================
// 8. Unknown and missing metadata
// ==========================================

describe("Unknown Metadata Handling", () => {

  it("returns unknown for an unrecognized protocol", () => {

    expect(
      assessAlgorithm(
        "PROTOCOL",
        "TLS 9.9",
        "Protocol"
      ).status
    ).toBe("UNKNOWN");

  });

  it("returns unknown for missing algorithm metadata", () => {

    expect(
      assessAlgorithm(
        "KEY_EXCHANGE",
        null,
        "Key Exchange"
      ).status
    ).toBe("UNKNOWN");

  });

  it("does not pass an entirely unknown configuration", () => {

    const result = assessSecurity(
      createInput({
        protocol: null,
        cipherSuite: null,
        keyExchangeGroup: null,
        signatureScheme: null,
        alpn: null,
      })
    );

    expect(result.overallStatus).toBe("UNKNOWN");
    expect(result.summary.unknown).toBe(8);
    expect(result.summary.passed).toBe(0);

  });

  it("prioritizes failures over unknown findings", () => {

    const result = assessSecurity(
      createInput({
        protocol: "SSL 3.0",
        cipherSuite: null,
        keyExchangeGroup: null,
        signatureScheme: null,
      })
    );

    expect(result.overallStatus).toBe("FAIL");

  });

});


// ==========================================
// 9. Handshake Explorer integration
// ==========================================

describe("Handshake Security Integration", () => {

  it("extracts metadata from the existing handshake", () => {

    const metadata =
      extractSecurityMetadata(tls13Handshake);

    expect(metadata.protocol).toBe("TLS 1.3");

    expect(metadata.cipherSuite)
      .toBe("TLS_AES_128_GCM_SHA256");

    expect(metadata.keyExchangeGroup)
      .toBe("X25519");

    expect(metadata.signatureScheme)
      .toBe("ecdsa_secp256r1_sha256");

    expect(metadata.alpn).toBe("h2");

  });

  it("assesses the existing simulated handshake", () => {

    const result =
      assessHandshakeSecurity(tls13Handshake);

    expect(result.summary.totalFindings).toBe(13);

    expect(result.overallStatus).toBe("WARNING");

  });

  it("detects a negotiation mismatch", () => {

    const scenario =
      structuredClone(tls13Handshake);

    const serverHello = scenario.messages.find(
      message => message.name === "ServerHello"
    );

    const cipher = serverHello?.fields.find(
      field => field.name === "Selected Cipher Suite"
    );

    if (!cipher) {
      throw new Error("Cipher metadata not found");
    }

    cipher.value =
      "TLS_CHACHA20_POLY1305_SHA256";

    const result =
      assessHandshakeSecurity(scenario);

    expect(result.overallStatus).toBe("FAIL");

    expect(
      result.findings.some(
        finding =>
          finding.id ===
          "negotiation-mismatch-cipher-suite"
      )
    ).toBe(true);

  });

  it("does not mutate the original handshake", () => {

    const original =
      structuredClone(tls13Handshake);

    assessHandshakeSecurity(tls13Handshake);

    expect(tls13Handshake).toEqual(original);

  });

});


// ==========================================
// 10. Assessment integrity
// ==========================================

describe("Assessment Integrity", () => {

  it("does not mutate assessment input", () => {

    const input = createInput();

    const original = structuredClone(input);

    assessSecurity(input);

    expect(input).toEqual(original);

  });

  it("produces deterministic assessment results", () => {

    const input = createInput();

    expect(
      assessSecurity(input)
    ).toEqual(
      assessSecurity(input)
    );

  });

  it("generates unique finding IDs", () => {

    const result = assessSecurity(createInput());

    const ids = result.findings.map(
      finding => finding.id
    );

    expect(new Set(ids).size).toBe(ids.length);

  });

  it("maintains consistent status counts", () => {

    const result = assessSecurity(createInput());

    const summary =
      summarizeFindings(result.findings);

    expect(
      summary.passed +
      summary.warnings +
      summary.failed +
      summary.unknown +
      summary.notApplicable
    ).toBe(summary.totalFindings);

  });

  it("maintains consistent severity counts", () => {

    const result = assessSecurity(createInput());

    const summary = result.summary;

    expect(
      summary.critical +
      summary.high +
      summary.medium +
      summary.low +
      summary.informational
    ).toBe(summary.totalFindings);

  });

  it("returns a separate copy of input metadata", () => {

    const input = createInput();

    const result = assessSecurity(input);

    expect(result.input).toEqual(input);
    expect(result.input).not.toBe(input);

  });

});
