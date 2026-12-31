
import { describe, it, expect } from "vitest";

import { analyzeNegotiation } from "../services/negotiationEngine";

import { tls13Handshake } from "../data/tls13Handshake";

import type {
  HandshakeScenario,
} from "../types/handshake";

import type {
  NegotiationCategory,
} from "../types/negotiation";

// ==========================================
// TEST UTILITIES
// ==========================================

function createScenario(): HandshakeScenario {
  return structuredClone(tls13Handshake);
}

function updateField(
  scenario: HandshakeScenario,
  messageName: string,
  fieldName: string,
  value: string
): void {

  const message = scenario.messages.find(
    (item) => item.name === messageName
  );

  if (!message) {
    throw new Error(
      `Message not found: ${messageName}`
    );
  }

  const field = message.fields.find(
    (item) => item.name === fieldName
  );

  if (!field) {
    throw new Error(
      `Field not found: ${fieldName}`
    );
  }

  field.value = value;
}

function getParameter(
  scenario: HandshakeScenario,
  category: NegotiationCategory
) {

  const result = analyzeNegotiation(scenario);

  const parameter = result.parameters.find(
    (item) => item.category === category
  );

  if (!parameter) {
    throw new Error(
      `Parameter not found: ${category}`
    );
  }

  return parameter;
}

// ==========================================
// NEGOTIATION ENGINE TEST SUITE
// ==========================================

describe("TLS Negotiation Intelligence Engine", () => {

  // TEST 1: Valid TLS 1.3 handshake

  it("matches all five valid TLS parameters", () => {

    const scenario = createScenario();

    const result = analyzeNegotiation(scenario);

    expect(result.totalParameters).toBe(5);
    expect(result.matchedParameters).toBe(5);
    expect(result.mismatchedParameters).toBe(0);
    expect(result.unknownParameters).toBe(0);

    expect(result.source).toBe("SIMULATED");
    expect(result.scenarioId).toBe(scenario.id);

    expect(
      getParameter(scenario, "PROTOCOL").selected
    ).toBe("TLS 1.3");

    expect(
      getParameter(scenario, "CIPHER_SUITE").selected
    ).toBe("TLS_AES_128_GCM_SHA256");

    expect(
      getParameter(scenario, "KEY_EXCHANGE").selected
    ).toBe("X25519");

    expect(
      getParameter(scenario, "SIGNATURE_SCHEME").selected
    ).toBe("ecdsa_secp256r1_sha256");

    expect(
      getParameter(scenario, "ALPN").selected
    ).toBe("h2");
  });

  // TEST 2: Unsupported cipher suite

  it("detects an unsupported cipher suite", () => {

    const scenario = createScenario();

    updateField(
      scenario,
      "ServerHello",
      "Selected Cipher Suite",
      "TLS_CHACHA20_POLY1305_SHA256"
    );

    const parameter = getParameter(
      scenario,
      "CIPHER_SUITE"
    );

    expect(parameter.status).toBe("MISMATCH");

    expect(
      analyzeNegotiation(scenario).mismatchedParameters
    ).toBe(1);
  });

  // TEST 3: Unsupported TLS version

  it("detects an unsupported TLS version", () => {

    const scenario = createScenario();

    updateField(
      scenario,
      "ServerHello",
      "Selected Version",
      "TLS 1.1"
    );

    const parameter = getParameter(
      scenario,
      "PROTOCOL"
    );

    expect(parameter.status).toBe("MISMATCH");
  });

  // TEST 4: Unsupported key exchange group

  it("detects an unsupported key exchange group", () => {

    const scenario = createScenario();

    updateField(
      scenario,
      "ServerHello",
      "Selected Key Exchange Group",
      "secp384r1"
    );

    const parameter = getParameter(
      scenario,
      "KEY_EXCHANGE"
    );

    expect(parameter.status).toBe("MISMATCH");
  });

  // TEST 5: Unsupported signature scheme

  it("detects an unsupported signature scheme", () => {

    const scenario = createScenario();

    updateField(
      scenario,
      "CertificateVerify",
      "Signature Scheme",
      "rsa_pss_rsae_sha512"
    );

    const parameter = getParameter(
      scenario,
      "SIGNATURE_SCHEME"
    );

    expect(parameter.status).toBe("MISMATCH");
  });

  // TEST 6: Unsupported ALPN selection

  it("detects an unsupported ALPN selection", () => {

    const scenario = createScenario();

    updateField(
      scenario,
      "EncryptedExtensions",
      "Selected ALPN",
      "custom-protocol"
    );

    const parameter = getParameter(
      scenario,
      "ALPN"
    );

    expect(parameter.status).toBe("MISMATCH");
  });

  // TEST 7: Missing ClientHello

  it("reports unknown when ClientHello is missing", () => {

    const scenario = createScenario();

    scenario.messages = scenario.messages.filter(
      (message) => message.name !== "ClientHello"
    );

    const result = analyzeNegotiation(scenario);

    expect(result.totalParameters).toBe(5);
    expect(result.unknownParameters).toBe(5);
    expect(result.matchedParameters).toBe(0);
    expect(result.mismatchedParameters).toBe(0);
  });

  // TEST 8: Missing ServerHello

  it("reports unknown for missing ServerHello fields", () => {

    const scenario = createScenario();

    scenario.messages = scenario.messages.filter(
      (message) => message.name !== "ServerHello"
    );

    const result = analyzeNegotiation(scenario);

    expect(result.unknownParameters).toBe(3);
    expect(result.matchedParameters).toBe(2);
    expect(result.mismatchedParameters).toBe(0);
  });

  // TEST 9: Missing ALPN selection

  it("reports unknown when ALPN selection is missing", () => {

    const scenario = createScenario();

    const message = scenario.messages.find(
      (item) => item.name === "EncryptedExtensions"
    );

    if (!message) {
      throw new Error("EncryptedExtensions missing");
    }

    message.fields = message.fields.filter(
      (field) => field.name !== "Selected ALPN"
    );

    const parameter = getParameter(
      scenario,
      "ALPN"
    );

    expect(parameter.status).toBe("UNKNOWN");
    expect(parameter.selected).toBeNull();
    expect(parameter.notSelected).toEqual([]);
  });

  // TEST 10: Duplicate client offers

  it("removes duplicate client offers", () => {

    const scenario = createScenario();

    updateField(
      scenario,
      "ClientHello",
      "Supported Groups",
      "X25519, secp256r1, X25519, secp256r1"
    );

    const parameter = getParameter(
      scenario,
      "KEY_EXCHANGE"
    );

    expect(parameter.offered).toEqual([
      "X25519",
      "secp256r1",
    ]);

    expect(parameter.notSelected).toEqual([
      "secp256r1",
    ]);

    expect(parameter.status).toBe("MATCHED");
  });

  // TEST 11: Hybrid PQC group offered and selected

  it("matches an advertised hybrid PQC group", () => {

    const scenario = createScenario();

    updateField(
      scenario,
      "ClientHello",
      "Supported Groups",
      "X25519, secp256r1, X25519MLKEM768"
    );

    updateField(
      scenario,
      "ServerHello",
      "Selected Key Exchange Group",
      "X25519MLKEM768"
    );

    const parameter = getParameter(
      scenario,
      "KEY_EXCHANGE"
    );

    expect(parameter.status).toBe("MATCHED");

    expect(parameter.selected).toBe(
      "X25519MLKEM768"
    );

    expect(parameter.notSelected).toEqual([
      "X25519",
      "secp256r1",
    ]);
  });

  // TEST 12: Hybrid PQC group not offered

  it("detects a hybrid PQC group not offered", () => {

    const scenario = createScenario();

    updateField(
      scenario,
      "ServerHello",
      "Selected Key Exchange Group",
      "X25519MLKEM768"
    );

    const parameter = getParameter(
      scenario,
      "KEY_EXCHANGE"
    );

    expect(parameter.status).toBe("MISMATCH");
  });

  // TEST 13: Input data integrity

  it("does not modify the input handshake data", () => {

    const scenario = createScenario();

    const original = structuredClone(scenario);

    analyzeNegotiation(scenario);

    expect(scenario).toEqual(original);
  });

});
