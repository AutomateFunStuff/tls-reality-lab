import { describe, it, expect } from "vitest";

import {
  assessHandshakeSecurity,
} from "../services/securityAssessmentEngine";

import type {
  HandshakeScenario,
  Endpoint,
} from "../types/handshake";

import { tls13Handshake } from "../data/tls13Handshake";
import { tls12Handshake } from "../data/tls12Handshake";
import { tls13MutualHandshake } from "../data/tls13MutualHandshake";
import { tls12MutualHandshake } from "../data/tls12MutualHandshake";
import { tls13HelloRetryHandshake } from "../data/tls13HelloRetryHandshake";


// ==========================================
// 1. Test Helpers
// ==========================================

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


function createHybridScenario(): HandshakeScenario {

  const scenario =
    structuredClone(tls13Handshake);

  scenario.id = "integration-hybrid-handshake";

  scenario.title = "Hybrid ML-KEM Integration Test";

  updateField(
    scenario,
    "ClientHello",
    "CLIENT",
    "Supported Groups",
    "X25519MLKEM768, X25519, secp256r1"
  );

  updateField(
    scenario,
    "ClientHello",
    "CLIENT",
    "Key Share",
    "X25519MLKEM768 public key share"
  );

  updateField(
    scenario,
    "ServerHello",
    "SERVER",
    "Selected Key Exchange Group",
    "X25519MLKEM768"
  );

  updateField(
    scenario,
    "ServerHello",
    "SERVER",
    "Server Key Share",
    "X25519MLKEM768 public key share"
  );

  return scenario;

}


// ==========================================
// 2. Supported Handshake Scenarios
// ==========================================

describe("Consolidated Security Assessment", () => {

  it("assesses TLS 1.3 full handshake", () => {

    const result =
      assessHandshakeSecurity(tls13Handshake);

    expect(result.summary.totalFindings).toBe(13);

    expect(result.overallStatus).toBe("WARNING");

    expect(result.forwardSecrecy).toBe(
      "CONDITIONAL"
    );

    expect(result.pqc.keyEstablishment).toBe(
      "CLASSICAL_ONLY"
    );

    expect(result.pqc.hndlExposure).toBe(
      "POTENTIAL_EXPOSURE"
    );

  });


  it("assesses TLS 1.2 full handshake", () => {

    const result =
      assessHandshakeSecurity(tls12Handshake);

    expect(result.input.protocol).toBe("TLS 1.2");

    expect(result.input.keyExchangeGroup).toBe(
      "secp256r1"
    );

    expect(result.forwardSecrecy).toBe(
      "CONDITIONAL"
    );

    expect(result.pqc.keyEstablishment).toBe(
      "CLASSICAL_ONLY"
    );

    expect(
      result.findings.some(
        finding => finding.status === "FAIL"
      )
    ).toBe(false);

  });


  it("assesses TLS 1.3 mutual authentication", () => {

    const result =
      assessHandshakeSecurity(
        tls13MutualHandshake
      );

    const server = result.findings.find(
      finding =>
        finding.id ===
        "server-authentication-compatibility"
    );

    const client = result.findings.find(
      finding =>
        finding.id ===
        "client-authentication-compatibility"
    );

    expect(server?.status).toBe("PASS");

    expect(client?.status).toBe("UNKNOWN");

    expect(result.overallStatus).toBe("UNKNOWN");

    expect(result.forwardSecrecy).toBe(
      "CONDITIONAL"
    );

  });


  it("assesses TLS 1.2 mutual authentication", () => {

    const result =
      assessHandshakeSecurity(
        tls12MutualHandshake
      );

    const server = result.findings.find(
      finding =>
        finding.id ===
        "server-authentication-compatibility"
    );

    const client = result.findings.find(
      finding =>
        finding.id ===
        "client-authentication-compatibility"
    );

    expect(server?.status).toBe("PASS");

    expect(client?.status).toBe("PASS");

    expect(result.forwardSecrecy).toBe(
      "CONDITIONAL"
    );

    expect(
      result.findings.some(
        finding => finding.status === "FAIL"
      )
    ).toBe(false);

  });


  it("assesses TLS 1.3 HelloRetryRequest", () => {

    const result =
      assessHandshakeSecurity(
        tls13HelloRetryHandshake
      );

    expect(result.input.keyExchangeGroup).toBe(
      "secp256r1"
    );

    expect(result.forwardSecrecy).toBe(
      "CONDITIONAL"
    );

    expect(result.pqc.hndlExposure).toBe(
      "POTENTIAL_EXPOSURE"
    );

    const sequence = result.findings.find(
      finding =>
        finding.id ===
        "hello-message-consistency"
    );

    expect(sequence?.status).toBe("PASS");

  });

});


// ==========================================
// 3. End-to-End Hybrid PQC Classification
// ==========================================

describe("Consolidated Hybrid PQC Assessment", () => {

  it("automatically classifies consistent hybrid key exchange", () => {

    const scenario = createHybridScenario();

    const result =
      assessHandshakeSecurity(scenario);

    expect(result.input.keyExchangeGroup).toBe(
      "X25519MLKEM768"
    );

    expect(result.pqc.keyEstablishment).toBe(
      "HYBRID"
    );

    expect(result.pqc.authentication).toBe(
      "CLASSICAL_ONLY"
    );

    expect(result.pqc.hndlExposure).toBe(
      "MITIGATED_BY_HYBRID"
    );

    expect(result.forwardSecrecy).toBe(
      "CONDITIONAL"
    );

  });


  it("suppresses hybrid mitigation for inconsistent key shares", () => {

    const scenario = createHybridScenario();

    updateField(
      scenario,
      "ClientHello",
      "CLIENT",
      "Key Share",
      "X25519 public key share"
    );

    const result =
      assessHandshakeSecurity(scenario);

    expect(result.overallStatus).toBe("FAIL");

    expect(result.forwardSecrecy).toBe("UNKNOWN");

    expect(result.pqc.keyEstablishment).toBe(
      "UNKNOWN"
    );

    expect(result.pqc.hndlExposure).toBe(
      "UNKNOWN"
    );

    const finding = result.findings.find(
      item =>
        item.id ===
        "tls13-client-key-share-consistency"
    );

    expect(finding?.status).toBe("FAIL");

  });

});


// ==========================================
// 4. Authentication Failure Propagation
// ==========================================

describe("Consolidated Authentication Failure", () => {

  it("propagates authentication incompatibility", () => {

    const scenario =
      structuredClone(tls13Handshake);

    updateField(
      scenario,
      "Certificate",
      "SERVER",
      "Public Key Algorithm",
      "RSA 2048"
    );

    const result =
      assessHandshakeSecurity(scenario);

    expect(result.overallStatus).toBe("FAIL");

    expect(result.pqc.authentication).toBe(
      "UNKNOWN"
    );

    const finding = result.findings.find(
      item =>
        item.id ===
        "server-authentication-compatibility"
    );

    expect(finding?.status).toBe("FAIL");

    expect(finding?.severity).toBe("HIGH");

  });

});


// ==========================================
// 5. Finding Consolidation
// ==========================================

describe("Consolidated Finding Integrity", () => {

  it("removes superseded findings and avoids duplicate IDs", () => {

    const result =
      assessHandshakeSecurity(tls13Handshake);

    const ids = result.findings.map(
      finding => finding.id
    );

    expect(new Set(ids).size).toBe(ids.length);

    expect(ids).not.toContain("forward-secrecy");

    expect(ids).not.toContain(
      "pqc-key-establishment"
    );

    expect(ids).not.toContain(
      "pqc-authentication"
    );

    expect(ids).toContain(
      "forward-secrecy-context"
    );

    expect(ids).toContain(
      "pqc-key-exchange-context"
    );

    expect(ids).toContain(
      "pqc-authentication-context"
    );

  });


  it("maintains accurate statistics without mutating input", () => {

    const scenario =
      structuredClone(tls13Handshake);

    const original =
      structuredClone(scenario);

    const first =
      assessHandshakeSecurity(scenario);

    const second =
      assessHandshakeSecurity(scenario);

    expect(first.summary.totalFindings).toBe(
      first.findings.length
    );

    expect(first.findings).toHaveLength(13);

    expect(
      first.findings.filter(
        item => item.status === "PASS"
      )
    ).toHaveLength(10);

    expect(
      first.findings.filter(
        item => item.status === "WARNING"
      )
    ).toHaveLength(3);

    expect(first).toEqual(second);

    expect(scenario).toEqual(original);

  });

});
