import { describe, expect, it } from "vitest";

import {
  summarizeHandshake,
} from "../services/handshakeSummaryEngine";

import {
  tls13Handshake,
} from "../data/tls13Handshake";

import {
  tls12Handshake,
} from "../data/tls12Handshake";

import {
  tls13MutualHandshake,
} from "../data/tls13MutualHandshake";

import {
  tls12MutualHandshake,
} from "../data/tls12MutualHandshake";

import {
  tls13HelloRetryHandshake,
} from "../data/tls13HelloRetryHandshake";


// ==========================================
// TLS 1.3 Full Handshake
// ==========================================

describe("TLS 1.3 full handshake summary", () => {

  const summary = summarizeHandshake(tls13Handshake);

  it("identifies the negotiated protocol", () => {
    expect(summary.protocol).toBe("TLS 1.3");
  });

  it("identifies cipher suite and encryption", () => {
    expect(summary.cipherSuite)
      .toBe("TLS_AES_128_GCM_SHA256");

    expect(summary.encryption)
      .toBe("AES-128-GCM");

    expect(summary.hashAlgorithm)
      .toBe("SHA-256");
  });

  it("identifies the key exchange group", () => {
    expect(summary.keyExchangeGroup)
      .toBe("X25519");
  });

  it("identifies server authentication", () => {
    expect(summary.serverAuthentication)
      .toBe("ECDSA P-256");

    expect(summary.serverSignatureScheme)
      .toBe("ecdsa_secp256r1_sha256");
  });

  it("identifies server-only authentication", () => {
    expect(summary.mutualTLS).toBe(false);

    expect(summary.clientAuthentication)
      .toBe("Not requested");

    expect(summary.clientSignatureScheme)
      .toBe("Not applicable");
  });

  it("reports ALPN, latency and message visibility", () => {
    expect(summary.applicationProtocol)
      .toBe("HTTP/2");

    expect(summary.estimatedRoundTrips).toBe(1);
    expect(summary.helloRetryCount).toBe(0);
    expect(summary.totalMessages).toBe(7);
    expect(summary.plaintextMessages).toBe(2);
    expect(summary.encryptedMessages).toBe(5);
  });

});


// ==========================================
// TLS 1.2 Full Handshake
// ==========================================

describe("TLS 1.2 full handshake summary", () => {

  const summary = summarizeHandshake(tls12Handshake);

  it("identifies the negotiated protocol", () => {
    expect(summary.protocol).toBe("TLS 1.2");
  });

  it("identifies cipher suite and encryption", () => {
    expect(summary.cipherSuite)
      .toBe("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");

    expect(summary.encryption)
      .toBe("AES-128-GCM");

    expect(summary.hashAlgorithm)
      .toBe("SHA-256");
  });

  it("extracts group from ServerKeyExchange", () => {
    expect(summary.keyExchangeGroup)
      .toBe("secp256r1");
  });

  it("identifies RSA server authentication", () => {
    expect(summary.serverAuthentication)
      .toBe("RSA 2048");

    expect(summary.serverSignatureScheme)
      .toBe("rsa_pkcs1_sha256");
  });

  it("identifies server-only authentication", () => {
    expect(summary.mutualTLS).toBe(false);

    expect(summary.clientAuthentication)
      .toBe("Not requested");

    expect(summary.clientSignatureScheme)
      .toBe("Not applicable");
  });

  it("reports ALPN, latency and message visibility", () => {
    expect(summary.applicationProtocol)
      .toBe("HTTP/2");

    expect(summary.estimatedRoundTrips).toBe(2);
    expect(summary.helloRetryCount).toBe(0);
    expect(summary.totalMessages).toBe(10);
    expect(summary.plaintextMessages).toBe(8);
    expect(summary.encryptedMessages).toBe(2);
  });

});


// ==========================================
// TLS 1.3 Mutual TLS
// ==========================================

describe("TLS 1.3 mutual TLS summary", () => {

  const summary =
    summarizeHandshake(tls13MutualHandshake);

  it("identifies TLS 1.3 and mutual authentication", () => {
    expect(summary.protocol).toBe("TLS 1.3");
    expect(summary.mutualTLS).toBe(true);
  });

  it("preserves negotiated cryptographic metadata", () => {
    expect(summary.cipherSuite)
      .toBe("TLS_AES_128_GCM_SHA256");

    expect(summary.keyExchangeGroup)
      .toBe("X25519");

    expect(summary.encryption)
      .toBe("AES-128-GCM");

    expect(summary.hashAlgorithm)
      .toBe("SHA-256");
  });

  it("identifies ECDSA server authentication", () => {
    expect(summary.serverAuthentication)
      .toBe("ECDSA P-256");

    expect(summary.serverSignatureScheme)
      .toBe("ecdsa_secp256r1_sha256");
  });

  it("identifies RSA client authentication", () => {
    expect(summary.clientAuthentication)
      .toBe("RSA 2048");

    expect(summary.clientSignatureScheme)
      .toBe("rsa_pss_rsae_sha256");
  });

  it("reports ALPN and estimated latency", () => {
    expect(summary.applicationProtocol)
      .toBe("HTTP/2");

    expect(summary.estimatedRoundTrips).toBe(1);
    expect(summary.helloRetryCount).toBe(0);
  });

  it("reports encrypted authentication messages", () => {
    expect(summary.totalMessages).toBe(10);
    expect(summary.plaintextMessages).toBe(2);
    expect(summary.encryptedMessages).toBe(8);
  });

});


// ==========================================
// TLS 1.2 Mutual TLS
// ==========================================

describe("TLS 1.2 mutual TLS summary", () => {

  const summary =
    summarizeHandshake(tls12MutualHandshake);

  it("identifies TLS 1.2 and mutual authentication", () => {
    expect(summary.protocol).toBe("TLS 1.2");
    expect(summary.mutualTLS).toBe(true);
  });

  it("preserves negotiated cryptographic metadata", () => {
    expect(summary.cipherSuite)
      .toBe("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");

    expect(summary.keyExchangeGroup)
      .toBe("secp256r1");

    expect(summary.encryption)
      .toBe("AES-128-GCM");

    expect(summary.hashAlgorithm)
      .toBe("SHA-256");
  });

  it("identifies RSA server authentication", () => {
    expect(summary.serverAuthentication)
      .toBe("RSA 2048");

    expect(summary.serverSignatureScheme)
      .toBe("rsa_pkcs1_sha256");
  });

  it("identifies ECDSA client authentication", () => {
    expect(summary.clientAuthentication)
      .toBe("ECDSA P-256");

    expect(summary.clientSignatureScheme)
      .toBe("ecdsa_secp256r1_sha256");
  });

  it("reports ALPN and estimated latency", () => {
    expect(summary.applicationProtocol)
      .toBe("HTTP/2");

    expect(summary.estimatedRoundTrips).toBe(2);
    expect(summary.helloRetryCount).toBe(0);
  });

  it("reports TLS 1.2 message visibility", () => {
    expect(summary.totalMessages).toBe(13);
    expect(summary.plaintextMessages).toBe(11);
    expect(summary.encryptedMessages).toBe(2);
  });

});


// ==========================================
// TLS 1.3 HelloRetryRequest
// ==========================================

describe("TLS 1.3 HelloRetryRequest summary", () => {

  const summary =
    summarizeHandshake(tls13HelloRetryHandshake);

  it("identifies the negotiated protocol", () => {
    expect(summary.protocol).toBe("TLS 1.3");
  });

  it("identifies the final negotiated group", () => {
    expect(summary.keyExchangeGroup)
      .toBe("secp256r1");
  });

  it("preserves cipher and encryption metadata", () => {
    expect(summary.cipherSuite)
      .toBe("TLS_AES_128_GCM_SHA256");

    expect(summary.encryption)
      .toBe("AES-128-GCM");

    expect(summary.hashAlgorithm)
      .toBe("SHA-256");
  });

  it("detects one retry request", () => {
    expect(summary.helloRetryCount).toBe(1);
  });

  it("accounts for the additional round trip", () => {
    expect(summary.estimatedRoundTrips).toBe(2);
  });

  it("reports retry message visibility", () => {
    expect(summary.totalMessages).toBe(9);
    expect(summary.plaintextMessages).toBe(4);
    expect(summary.encryptedMessages).toBe(5);

    expect(summary.mutualTLS).toBe(false);
  });

});


// ==========================================
// Missing Metadata and Mutation Isolation
// ==========================================

describe("Handshake summary engine resilience", () => {

  it("handles an empty message sequence", () => {

    const scenario = structuredClone(tls13Handshake);

    scenario.messages = [];

    const summary = summarizeHandshake(scenario);

    expect(summary.protocol).toBe("Unknown");
    expect(summary.cipherSuite).toBe("Unknown");
    expect(summary.keyExchangeGroup).toBe("Unknown");
    expect(summary.serverAuthentication).toBe("Unknown");
    expect(summary.applicationProtocol).toBe("Unknown");
    expect(summary.totalMessages).toBe(0);
    expect(summary.plaintextMessages).toBe(0);
    expect(summary.encryptedMessages).toBe(0);

  });

  it("handles missing cipher suite metadata", () => {

    const scenario = structuredClone(tls13Handshake);

    scenario.messages = scenario.messages.map(message =>
      message.name === "ServerHello"
        ? {
            ...message,
            fields: message.fields.filter(
              field => field.name !== "Selected Cipher Suite"
            ),
          }
        : message
    );

    const summary = summarizeHandshake(scenario);

    expect(summary.cipherSuite).toBe("Unknown");
    expect(summary.encryption).toBe("Unknown");
    expect(summary.hashAlgorithm).toBe("Unknown");

  });

  it("handles missing server certificate metadata", () => {

    const scenario = structuredClone(tls13Handshake);

    scenario.messages = scenario.messages.filter(
      message =>
        !(
          message.name === "Certificate" &&
          message.sender === "SERVER"
        )
    );

    const summary = summarizeHandshake(scenario);

    expect(summary.serverAuthentication)
      .toBe("Unknown");

  });

  it("handles missing client certificate metadata", () => {

    const scenario =
      structuredClone(tls13MutualHandshake);

    scenario.messages = scenario.messages.filter(
      message =>
        !(
          message.name === "Certificate" &&
          message.sender === "CLIENT"
        )
    );

    const summary = summarizeHandshake(scenario);

    expect(summary.mutualTLS).toBe(true);

    expect(summary.clientAuthentication)
      .toBe("Unknown");

    expect(summary.serverAuthentication)
      .toBe("ECDSA P-256");

  });

  it("does not mutate the input scenario", () => {

    const scenarios = [
      tls13Handshake,
      tls12Handshake,
      tls13MutualHandshake,
      tls12MutualHandshake,
      tls13HelloRetryHandshake,
    ];

    for (const scenario of scenarios) {

      const original = structuredClone(scenario);

      const first = summarizeHandshake(scenario);
      const second = summarizeHandshake(scenario);

      expect(scenario).toEqual(original);
      expect(first).toEqual(second);

      expect(
        first.plaintextMessages +
        first.encryptedMessages
      ).toBe(first.totalMessages);

    }

  });

});
