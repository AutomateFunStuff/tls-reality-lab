import { describe, expect, it } from "vitest";

import type {
  Endpoint,
  HandshakeScenario,
} from "../types/handshake";

import {
  analyzeNegotiation,
} from "../services/negotiationEngine";

import { tls12Handshake } from "../data/tls12Handshake";
import { tls13Handshake } from "../data/tls13Handshake";
import { tls12MutualHandshake } from "../data/tls12MutualHandshake";
import { tls13MutualHandshake } from "../data/tls13MutualHandshake";
import { tls13HelloRetryHandshake } from "../data/tls13HelloRetryHandshake";


function parameter(
  scenario: HandshakeScenario,
  id: string
) {
  const result = analyzeNegotiation(scenario)
    .parameters.find(item => item.id === id);

  if (!result) {
    throw new Error(`Missing parameter: ${id}`);
  }

  return result;
}


function updateField(
  scenario: HandshakeScenario,
  messageName: string,
  sender: Endpoint,
  fieldName: string,
  value: string,
  occurrence = 0
): void {
  const message = scenario.messages.filter(
    item =>
      item.name === messageName &&
      item.sender === sender
  )[occurrence];

  const field = message?.fields.find(
    item => item.name === fieldName
  );

  if (!field) {
    throw new Error(
      `Missing field: ${messageName}/${fieldName}`
    );
  }

  field.value = value;
}


// ==========================================
// 1. Successful Scenarios — 5 tests
// ==========================================

describe("Successful protocol-aware negotiation", () => {

  it.each([
    { scenario: tls12Handshake, count: 5 },
    { scenario: tls13Handshake, count: 5 },
    { scenario: tls12MutualHandshake, count: 6 },
    { scenario: tls13MutualHandshake, count: 6 },
    { scenario: tls13HelloRetryHandshake, count: 11 },
  ])("$scenario.title", ({ scenario, count }) => {

    const result = analyzeNegotiation(scenario);

    expect(result.totalParameters).toBe(count);
    expect(result.matchedParameters).toBe(count);
    expect(result.mismatchedParameters).toBe(0);
    expect(result.unknownParameters).toBe(0);

  });

});


// ==========================================
// 2. Protocol-Specific Extraction — 10 tests
// ==========================================

describe("Protocol-specific metadata extraction", () => {

  it.each([
    {
      scenario: tls12Handshake,
      id: "protocol",
      value: "TLS 1.2",
      source: "ServerHello",
    },
    {
      scenario: tls12Handshake,
      id: "cipher-suite",
      value: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
      source: "ServerHello",
    },
    {
      scenario: tls12Handshake,
      id: "key-exchange",
      value: "secp256r1",
      source: "ServerKeyExchange",
    },
    {
      scenario: tls12Handshake,
      id: "signature-scheme",
      value: "rsa_pkcs1_sha256",
      source: "ServerKeyExchange",
    },
    {
      scenario: tls12Handshake,
      id: "alpn",
      value: "h2",
      source: "ServerHello",
    },
    {
      scenario: tls13Handshake,
      id: "protocol",
      value: "TLS 1.3",
      source: "ServerHello",
    },
    {
      scenario: tls13Handshake,
      id: "cipher-suite",
      value: "TLS_AES_128_GCM_SHA256",
      source: "ServerHello",
    },
    {
      scenario: tls13Handshake,
      id: "key-exchange",
      value: "X25519",
      source: "ServerHello",
    },
    {
      scenario: tls13Handshake,
      id: "signature-scheme",
      value: "ecdsa_secp256r1_sha256",
      source: "CertificateVerify",
    },
    {
      scenario: tls13Handshake,
      id: "alpn",
      value: "h2",
      source: "EncryptedExtensions",
    },
  ])(
    "$scenario.version: $id",
    ({ scenario, id, value, source }) => {

      const result = parameter(scenario, id);

      expect(result.selected).toBe(value);
      expect(result.sourceMessage).toBe(source);
      expect(result.status).toBe("MATCHED");

    }
  );

});


// ==========================================
// 3. Mutual TLS Authentication — 4 tests
// ==========================================

describe("Sender-aware mutual TLS authentication", () => {

  it.each([
    {
      scenario: tls13MutualHandshake,
      id: "signature-scheme",
      value: "ecdsa_secp256r1_sha256",
    },
    {
      scenario: tls13MutualHandshake,
      id: "client-signature-scheme",
      value: "rsa_pss_rsae_sha256",
    },
    {
      scenario: tls12MutualHandshake,
      id: "signature-scheme",
      value: "rsa_pkcs1_sha256",
    },
    {
      scenario: tls12MutualHandshake,
      id: "client-signature-scheme",
      value: "ecdsa_secp256r1_sha256",
    },
  ])(
    "$scenario.version: $id",
    ({ scenario, id, value }) => {

      const result = parameter(scenario, id);

      expect(result.selected).toBe(value);
      expect(result.status).toBe("MATCHED");

    }
  );

});


// ==========================================
// 4. HelloRetryRequest Validation — 6 tests
// ==========================================

describe("HelloRetryRequest consistency", () => {

  it.each([
    "hrr-requested-group",
    "hrr-initial-key-share",
    "hrr-retry-key-share",
    "hrr-final-group",
    "hrr-cipher-consistency",
    "hrr-count",
  ])("validates %s", id => {

    expect(
      parameter(tls13HelloRetryHandshake, id).status
    ).toBe("MATCHED");

  });

});


// ==========================================
// 5. Negotiation Mismatch Detection — 6 tests
// ==========================================

interface MismatchCase {
  scenario: HandshakeScenario;
  message: string;
  sender: Endpoint;
  field: string;
  value: string;
  id: string;
}

const mismatchCases: MismatchCase[] = [
  {
    scenario: tls13Handshake,
    message: "ServerHello",
    sender: "SERVER",
    field: "Selected Version",
    value: "TLS 1.1",
    id: "protocol",
  },
  {
    scenario: tls13Handshake,
    message: "ServerHello",
    sender: "SERVER",
    field: "Selected Cipher Suite",
    value: "TLS_CHACHA20_POLY1305_SHA256",
    id: "cipher-suite",
  },
  {
    scenario: tls12Handshake,
    message: "ServerKeyExchange",
    sender: "SERVER",
    field: "Selected Key Exchange Group",
    value: "X448",
    id: "key-exchange",
  },
  {
    scenario: tls12Handshake,
    message: "ServerKeyExchange",
    sender: "SERVER",
    field: "Signature Scheme",
    value: "ed25519",
    id: "signature-scheme",
  },
  {
    scenario: tls13Handshake,
    message: "EncryptedExtensions",
    sender: "SERVER",
    field: "Selected ALPN",
    value: "unsupported-protocol",
    id: "alpn",
  },
  {
    scenario: tls13MutualHandshake,
    message: "CertificateVerify",
    sender: "CLIENT",
    field: "Signature Scheme",
    value: "ed25519",
    id: "client-signature-scheme",
  },
];


describe("Negotiation mismatch detection", () => {

  it.each(mismatchCases)(
    "detects $id mismatch",
    ({ scenario, message, sender, field, value, id }) => {

      const copy = structuredClone(scenario);

      updateField(
        copy, message, sender, field, value
      );

      expect(parameter(copy, id).status)
        .toBe("MISMATCH");

      expect(
        analyzeNegotiation(copy).mismatchedParameters
      ).toBeGreaterThan(0);

    }
  );

});


// ==========================================
// 6. Invalid HRR Scenarios — 6 tests
// ==========================================

describe("Invalid HelloRetryRequest metadata", () => {

  it("rejects an unsupported requested group", () => {

    const copy = structuredClone(tls13HelloRetryHandshake);

    updateField(
      copy,
      "HelloRetryRequest",
      "SERVER",
      "Requested Key Exchange Group",
      "X448"
    );

    expect(parameter(copy, "hrr-requested-group").status)
      .toBe("MISMATCH");

  });

  it("detects an unnecessary group retry", () => {

    const copy = structuredClone(tls13HelloRetryHandshake);

    updateField(
      copy,
      "ClientHello",
      "CLIENT",
      "Key Share",
      "secp256r1 public key share"
    );

    expect(parameter(copy, "hrr-initial-key-share").status)
      .toBe("MISMATCH");

  });

  it("detects an incorrect retry key share", () => {

    const copy = structuredClone(tls13HelloRetryHandshake);

    updateField(
      copy,
      "ClientHello",
      "CLIENT",
      "Key Share",
      "X25519 public key share",
      1
    );

    expect(parameter(copy, "hrr-retry-key-share").status)
      .toBe("MISMATCH");

  });

  it("detects multiple retry key shares", () => {

    const copy = structuredClone(tls13HelloRetryHandshake);

    updateField(
      copy,
      "ClientHello",
      "CLIENT",
      "Key Share",
      "secp256r1 public key share, X25519 public key share",
      1
    );

    expect(parameter(copy, "hrr-retry-key-share").status)
      .toBe("MISMATCH");

  });

  it("detects a changed final key exchange group", () => {

    const copy = structuredClone(tls13HelloRetryHandshake);

    updateField(
      copy,
      "ServerHello",
      "SERVER",
      "Selected Key Exchange Group",
      "X25519"
    );

    expect(parameter(copy, "hrr-final-group").status)
      .toBe("MISMATCH");

  });

  it("detects a changed final cipher suite", () => {

    const copy = structuredClone(tls13HelloRetryHandshake);

    updateField(
      copy,
      "ServerHello",
      "SERVER",
      "Selected Cipher Suite",
      "TLS_AES_256_GCM_SHA384"
    );

    expect(parameter(copy, "hrr-cipher-consistency").status)
      .toBe("MISMATCH");

  });

});


// ==========================================
// 7. Resilience and Isolation — 3 tests
// ==========================================

describe("Negotiation engine resilience", () => {

  it("handles an empty message sequence", () => {

    const copy = structuredClone(tls13Handshake);

    copy.messages = [];

    const result = analyzeNegotiation(copy);

    expect(result.totalParameters).toBe(5);
    expect(result.unknownParameters).toBe(5);
    expect(result.matchedParameters).toBe(0);
    expect(result.mismatchedParameters).toBe(0);

  });

  it("handles missing server authentication metadata", () => {

    const copy = structuredClone(tls13MutualHandshake);

    copy.messages = copy.messages.filter(
      message =>
        !(
          message.name === "CertificateVerify" &&
          message.sender === "SERVER"
        )
    );

    expect(parameter(copy, "signature-scheme").status)
      .toBe("UNKNOWN");

    expect(parameter(copy, "client-signature-scheme").status)
      .toBe("MATCHED");

  });

  it("does not mutate any registered scenario", () => {

    const scenarios = [
      tls12Handshake,
      tls13Handshake,
      tls12MutualHandshake,
      tls13MutualHandshake,
      tls13HelloRetryHandshake,
    ];

    const original = structuredClone(scenarios);

    for (const scenario of scenarios) {

      const result = analyzeNegotiation(scenario);

      expect(
        result.matchedParameters +
        result.mismatchedParameters +
        result.unknownParameters
      ).toBe(result.totalParameters);

      expect(
        new Set(
          result.parameters.map(item => item.id)
        ).size
      ).toBe(result.totalParameters);

    }

    expect(scenarios).toEqual(original);

  });

});
