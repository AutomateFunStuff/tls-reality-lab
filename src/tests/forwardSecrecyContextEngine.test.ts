import { describe, it, expect } from "vitest";

import {
  assessForwardSecrecyContext,
  createForwardSecrecyContextFinding,
} from "../services/forwardSecrecyContextEngine";

import type {
  HandshakeScenario,
} from "../types/handshake";

import { tls13Handshake } from "../data/tls13Handshake";
import { tls12Handshake } from "../data/tls12Handshake";
import { tls13MutualHandshake } from "../data/tls13MutualHandshake";
import { tls12MutualHandshake } from "../data/tls12MutualHandshake";
import { tls13HelloRetryHandshake } from "../data/tls13HelloRetryHandshake";


function updateField(
  scenario: HandshakeScenario,
  messageName: string,
  fieldName: string,
  value: string
): void {

  const field = scenario.messages.find(
    message => message.name === messageName
  )?.fields.find(
    item => item.name === fieldName
  );

  if (!field) {
    throw new Error(`Missing field: ${fieldName}`);
  }

  field.value = value;

}


// ==========================================
// 1. Successful Handshake Scenarios
// ==========================================

describe("Forward Secrecy Context", () => {

  const scenarios = [

    tls13Handshake,

    tls12Handshake,

    tls13MutualHandshake,

    tls12MutualHandshake,

    tls13HelloRetryHandshake,

  ];

  for (const scenario of scenarios) {

    it(`assesses ${scenario.title}`, () => {

      const result =
        assessForwardSecrecyContext(
          scenario,
          "CONDITIONAL"
        );

      expect(result.status).toBe("CONDITIONAL");

      expect(result.baselineStatus).toBe(
        "CONDITIONAL"
      );

      expect(result.blockingChecks).toEqual([]);

    });

  }

});


// ==========================================
// 2. Protocol and Cipher Inconsistencies
// ==========================================

describe("Protocol and Cipher Consistency", () => {

  it("returns unknown for inconsistent protocol metadata", () => {

    const scenario =
      structuredClone(tls13Handshake);

    updateField(
      scenario,
      "ServerHello",
      "Selected Version",
      "TLS 1.2"
    );

    const result =
      assessForwardSecrecyContext(
        scenario,
        "CONDITIONAL"
      );

    expect(result.status).toBe("UNKNOWN");

    expect(result.blockingChecks).toContain(
      "consistency:protocol-version-consistency"
    );

  });

  it("returns unknown when the selected cipher was not offered", () => {

    const scenario =
      structuredClone(tls13Handshake);

    updateField(
      scenario,
      "ServerHello",
      "Selected Cipher Suite",
      "TLS_CHACHA20_POLY1305_SHA256"
    );

    const result =
      assessForwardSecrecyContext(
        scenario,
        "CONDITIONAL"
      );

    expect(result.status).toBe("UNKNOWN");

    expect(result.blockingChecks).toContain(
      "negotiation:cipher-suite"
    );

  });

});


// ==========================================
// 3. Key Exchange Inconsistencies
// ==========================================

describe("Key Exchange Consistency", () => {

  it("returns unknown for an inconsistent client key share", () => {

    const scenario =
      structuredClone(tls13Handshake);

    updateField(
      scenario,
      "ClientHello",
      "Key Share",
      "secp256r1 public key share"
    );

    const result =
      assessForwardSecrecyContext(
        scenario,
        "CONDITIONAL"
      );

    expect(result.status).toBe("UNKNOWN");

    expect(result.blockingChecks).toContain(
      "consistency:tls13-client-key-share-consistency"
    );

  });

  it("returns unknown for an inconsistent server key share", () => {

    const scenario =
      structuredClone(tls13Handshake);

    updateField(
      scenario,
      "ServerHello",
      "Server Key Share",
      "secp384r1 public key share"
    );

    const result =
      assessForwardSecrecyContext(
        scenario,
        "CONDITIONAL"
      );

    expect(result.status).toBe("UNKNOWN");

    expect(result.blockingChecks).toContain(
      "consistency:server-key-share-consistency"
    );

  });

  it("returns unknown for missing TLS 1.2 client exchange metadata", () => {

    const scenario =
      structuredClone(tls12Handshake);

    scenario.messages =
      scenario.messages.filter(
        message =>
          message.name !== "ClientKeyExchange"
      );

    const result =
      assessForwardSecrecyContext(
        scenario,
        "CONDITIONAL"
      );

    expect(result.status).toBe("UNKNOWN");

    expect(result.blockingChecks).toContain(
      "consistency:tls12-client-key-exchange-consistency"
    );

  });

});


// ==========================================
// 4. HelloRetryRequest Consistency
// ==========================================

describe("Forward Secrecy Retry Consistency", () => {

  it("returns unknown for invalid retry ordering", () => {

    const scenario =
      structuredClone(tls13HelloRetryHandshake);

    scenario.messages.reverse();

    const result =
      assessForwardSecrecyContext(
        scenario,
        "CONDITIONAL"
      );

    expect(result.status).toBe("UNKNOWN");

    expect(result.blockingChecks).toContain(
      "consistency:hello-message-consistency"
    );

  });

});


// ==========================================
// 5. Baseline Classification Handling
// ==========================================

describe("Baseline Forward Secrecy Classification", () => {

  it("does not upgrade unknown algorithm classification", () => {

    const result =
      assessForwardSecrecyContext(
        tls13Handshake,
        "UNKNOWN"
      );

    expect(result.status).toBe("UNKNOWN");

    expect(result.baselineStatus).toBe("UNKNOWN");

  });

  it("keeps simulated support conditional", () => {

    const result =
      assessForwardSecrecyContext(
        tls13Handshake,
        "SUPPORTED"
      );

    expect(result.status).toBe("CONDITIONAL");

    expect(result.baselineStatus).toBe("SUPPORTED");

    expect(result.blockingChecks).toEqual([]);

  });

});


// ==========================================
// 6. Security Finding Generation
// ==========================================

describe("Forward Secrecy Security Findings", () => {

  it("generates findings matching context classification", () => {

    const conditional =
      assessForwardSecrecyContext(
        tls13Handshake,
        "CONDITIONAL"
      );

    const conditionalFinding =
      createForwardSecrecyContextFinding(
        tls13Handshake,
        conditional
      );

    expect(conditionalFinding.id).toBe(
      "forward-secrecy-context"
    );

    expect(conditionalFinding.status).toBe("WARNING");

    expect(conditionalFinding.severity).toBe("LOW");

    const unknown =
      assessForwardSecrecyContext(
        tls13Handshake,
        "UNKNOWN"
      );

    const unknownFinding =
      createForwardSecrecyContextFinding(
        tls13Handshake,
        unknown
      );

    expect(unknownFinding.status).toBe("UNKNOWN");

    expect(unknownFinding.severity).toBe("INFO");

    expect(unknownFinding.observedValue).toBe("UNKNOWN");

  });

});


// ==========================================
// 7. Assessment Integrity
// ==========================================

describe("Forward Secrecy Assessment Integrity", () => {

  it("does not mutate the original handshake", () => {

    const original =
      structuredClone(tls13HelloRetryHandshake);

    assessForwardSecrecyContext(
      tls13HelloRetryHandshake,
      "CONDITIONAL"
    );

    expect(tls13HelloRetryHandshake).toEqual(original);

  });

});
