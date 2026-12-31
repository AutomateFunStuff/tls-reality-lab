import { describe, it, expect } from "vitest";

import {
  classifyCertificateKey,
  classifySignatureScheme,
  assessAuthenticationCompatibility,
  assessAuthenticationContext,
} from "../services/authenticationContextEngine";

import type {
  HandshakeScenario,
  Endpoint,
} from "../types/handshake";

import { tls13Handshake } from "../data/tls13Handshake";
import { tls12Handshake } from "../data/tls12Handshake";
import { tls13MutualHandshake } from "../data/tls13MutualHandshake";
import { tls12MutualHandshake } from "../data/tls12MutualHandshake";
import { tls13HelloRetryHandshake } from "../data/tls13HelloRetryHandshake";


function updateField(
  scenario: HandshakeScenario,
  messageName: string,
  sender: Endpoint,
  fieldName: string,
  value: string
): void {

  const field = scenario.messages.find(
    message =>
      message.name === messageName &&
      message.sender === sender
  )?.fields.find(
    item => item.name === fieldName
  );

  if (!field) {
    throw new Error(`Missing field: ${fieldName}`);
  }

  field.value = value;

}


// ==========================================
// 1. Certificate Key Classification
// ==========================================

describe("Certificate Key Classification", () => {

  it("recognizes RSA public keys", () => {

    expect(
      classifyCertificateKey("RSA 2048")
    ).toBe("RSA");

  });

  it("recognizes elliptic curve public keys", () => {

    expect(
      classifyCertificateKey("Elliptic Curve P-256")
    ).toBe("ECDSA");

  });

  it("recognizes ECDSA public keys", () => {

    expect(
      classifyCertificateKey("ECDSA P-384")
    ).toBe("ECDSA");

  });

  it("recognizes Ed25519 and Ed448", () => {

    expect(
      classifyCertificateKey("Ed25519")
    ).toBe("ED25519");

    expect(
      classifyCertificateKey("Ed448")
    ).toBe("ED448");

  });

  it("returns unknown for unsupported or missing keys", () => {

    expect(
      classifyCertificateKey(null)
    ).toBe("UNKNOWN");

    expect(
      classifyCertificateKey("ML-DSA-65")
    ).toBe("UNKNOWN");

    expect(
      classifyCertificateKey("")
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 2. Signature Scheme Classification
// ==========================================

describe("Signature Scheme Classification", () => {

  it("recognizes RSA PKCS1 signatures", () => {

    expect(
      classifySignatureScheme("rsa_pkcs1_sha256")
    ).toBe("RSA");

  });

  it("recognizes RSA PSS signatures", () => {

    expect(
      classifySignatureScheme("rsa_pss_rsae_sha256")
    ).toBe("RSA");

    expect(
      classifySignatureScheme("rsa_pss_pss_sha384")
    ).toBe("RSA");

  });

  it("recognizes ECDSA signatures", () => {

    expect(
      classifySignatureScheme("ecdsa_secp256r1_sha256")
    ).toBe("ECDSA");

    expect(
      classifySignatureScheme("ecdsa_secp384r1_sha384")
    ).toBe("ECDSA");

  });

  it("recognizes EdDSA signatures", () => {

    expect(
      classifySignatureScheme("ed25519")
    ).toBe("ED25519");

    expect(
      classifySignatureScheme("ed448")
    ).toBe("ED448");

  });

  it("returns unknown for unsupported signatures", () => {

    expect(
      classifySignatureScheme("unknown_signature")
    ).toBe("UNKNOWN");

    expect(
      classifySignatureScheme(null)
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 3. Supported Handshake Scenarios
// ==========================================

describe("Handshake Authentication Context", () => {

  it("assesses TLS 1.3 server authentication", () => {

    const findings =
      assessAuthenticationContext(tls13Handshake);

    expect(findings).toHaveLength(1);

    expect(findings[0].status).toBe("PASS");

    expect(findings[0].id).toBe(
      "server-authentication-compatibility"
    );

  });

  it("assesses TLS 1.2 server authentication", () => {

    const findings =
      assessAuthenticationContext(tls12Handshake);

    expect(findings).toHaveLength(1);

    expect(findings[0].status).toBe("PASS");

  });

  it("assesses TLS 1.3 mutual authentication independently", () => {

    const findings =
      assessAuthenticationContext(tls13MutualHandshake);

    expect(findings).toHaveLength(2);

    expect(
      findings.find(
        item =>
          item.id ===
          "server-authentication-compatibility"
      )?.status
    ).toBe("PASS");

    expect(
      findings.find(
        item =>
          item.id ===
          "client-authentication-compatibility"
      )?.status
    ).toBe("UNKNOWN");

  });

  it("assesses TLS 1.2 mutual authentication independently", () => {

    const findings =
      assessAuthenticationContext(tls12MutualHandshake);

    expect(findings).toHaveLength(2);

    expect(
      findings.every(
        item => item.status === "PASS"
      )
    ).toBe(true);

  });

  it("assesses server authentication after HelloRetryRequest", () => {

    const findings =
      assessAuthenticationContext(
        tls13HelloRetryHandshake
      );

    expect(findings).toHaveLength(1);

    expect(findings[0].status).toBe("PASS");

  });

});


// ==========================================
// 4. Authentication Incompatibility
// ==========================================

describe("Authentication Incompatibility", () => {

  it("detects incompatible certificate key families", () => {

    const scenario =
      structuredClone(tls13Handshake);

    updateField(
      scenario,
      "Certificate",
      "SERVER",
      "Public Key Algorithm",
      "RSA 2048"
    );

    const finding =
      assessAuthenticationCompatibility(
        scenario,
        "SERVER"
      );

    expect(finding.status).toBe("FAIL");

    expect(finding.severity).toBe("HIGH");

  });

  it("detects incompatible TLS 1.3 ECDSA curves", () => {

    const scenario =
      structuredClone(tls13Handshake);

    updateField(
      scenario,
      "Certificate",
      "SERVER",
      "Public Key Algorithm",
      "Elliptic Curve P-384"
    );

    expect(
      assessAuthenticationCompatibility(
        scenario,
        "SERVER"
      ).status
    ).toBe("FAIL");

  });

  it("rejects RSA PKCS1 handshake signatures in TLS 1.3", () => {

    const scenario =
      structuredClone(tls13Handshake);

    updateField(
      scenario,
      "Certificate",
      "SERVER",
      "Public Key Algorithm",
      "RSA 2048"
    );

    updateField(
      scenario,
      "CertificateVerify",
      "SERVER",
      "Signature Scheme",
      "rsa_pkcs1_sha256"
    );

    expect(
      assessAuthenticationCompatibility(
        scenario,
        "SERVER"
      ).status
    ).toBe("FAIL");

  });

});


// ==========================================
// 5. Missing Authentication Metadata
// ==========================================

describe("Missing Authentication Metadata", () => {

  it("returns unknown when the server certificate is unavailable", () => {

    const scenario =
      structuredClone(tls13Handshake);

    scenario.messages =
      scenario.messages.filter(
        message =>
          !(
            message.name === "Certificate" &&
            message.sender === "SERVER"
          )
      );

    expect(
      assessAuthenticationCompatibility(
        scenario,
        "SERVER"
      ).status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 6. Assessment Integrity
// ==========================================

describe("Authentication Assessment Integrity", () => {

  it("does not mutate the original handshake", () => {

    const original =
      structuredClone(tls13MutualHandshake);

    assessAuthenticationContext(
      tls13MutualHandshake
    );

    expect(tls13MutualHandshake).toEqual(original);

  });

});
