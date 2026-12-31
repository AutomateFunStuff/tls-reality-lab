import { describe, it, expect } from "vitest";

import {
  assessHandshakeConsistency,
  assessProtocolConsistency,
  assessRetryConsistency,
  assessTLS13ClientKeyShare,
  assessTLS12ClientKeyExchange,
  assessServerKeyShare,
} from "../services/handshakeConsistencyEngine";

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

  const field = scenario.messages
    .find(message => message.name === messageName)
    ?.fields.find(item => item.name === fieldName);

  if (!field) {
    throw new Error(`Missing field: ${fieldName}`);
  }

  field.value = value;

}


function removeMessage(
  scenario: HandshakeScenario,
  name: string
): void {

  scenario.messages = scenario.messages.filter(
    message => message.name !== name
  );

}


// ==========================================
// 1. Successful handshake scenarios
// ==========================================

describe("Valid Handshake Consistency", () => {

  const scenarios = [
    tls13Handshake,
    tls12Handshake,
    tls13MutualHandshake,
    tls12MutualHandshake,
    tls13HelloRetryHandshake,
  ];

  for (const scenario of scenarios) {

    it(`passes all checks for ${scenario.title}`, () => {

      const findings =
        assessHandshakeConsistency(scenario);

      expect(findings).toHaveLength(4);

      expect(
        findings.every(item => item.status === "PASS")
      ).toBe(true);

    });

  }

});


// ==========================================
// 2. Protocol consistency
// ==========================================

describe("Protocol Consistency", () => {

  it("detects a conflicting protocol version", () => {

    const scenario = structuredClone(tls13Handshake);

    updateField(
      scenario,
      "ServerHello",
      "Selected Version",
      "TLS 1.2"
    );

    expect(
      assessProtocolConsistency(scenario).status
    ).toBe("FAIL");

  });

  it("returns unknown without ServerHello", () => {

    const scenario = structuredClone(tls13Handshake);

    removeMessage(scenario, "ServerHello");

    expect(
      assessProtocolConsistency(scenario).status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 3. HelloRetryRequest consistency
// ==========================================

describe("HelloRetryRequest Consistency", () => {

  it("rejects duplicate retry requests", () => {

    const scenario =
      structuredClone(tls13HelloRetryHandshake);

    const retry = scenario.messages.find(
      message => message.name === "HelloRetryRequest"
    );

    if (!retry) {
      throw new Error("Missing retry message");
    }

    scenario.messages.push(structuredClone(retry));

    expect(
      assessRetryConsistency(scenario).status
    ).toBe("FAIL");

  });

  it("rejects incorrectly ordered retry messages", () => {

    const scenario =
      structuredClone(tls13HelloRetryHandshake);

    scenario.messages.reverse();

    expect(
      assessRetryConsistency(scenario).status
    ).toBe("FAIL");

  });

  it("rejects HelloRetryRequest in TLS 1.2", () => {

    const scenario =
      structuredClone(tls13HelloRetryHandshake);

    scenario.version = "TLS 1.2";

    expect(
      assessRetryConsistency(scenario).status
    ).toBe("FAIL");

  });

  it("returns unknown for incomplete retry metadata", () => {

    const scenario =
      structuredClone(tls13HelloRetryHandshake);

    removeMessage(scenario, "ServerHello");

    expect(
      assessRetryConsistency(scenario).status
    ).toBe("UNKNOWN");

  });

  it("rejects duplicate ClientHello without retry", () => {

    const scenario = structuredClone(tls13Handshake);

    scenario.messages.unshift(
      structuredClone(scenario.messages[0])
    );

    expect(
      assessRetryConsistency(scenario).status
    ).toBe("FAIL");

  });

});


// ==========================================
// 4. TLS 1.3 client key share consistency
// ==========================================

describe("TLS 1.3 Client Key Share", () => {

  it("detects a conflicting client key share", () => {

    const scenario = structuredClone(tls13Handshake);

    updateField(
      scenario,
      "ClientHello",
      "Key Share",
      "secp256r1 public key share"
    );

    expect(
      assessTLS13ClientKeyShare(scenario).status
    ).toBe("FAIL");

  });

  it("returns unknown for missing key share metadata", () => {

    const scenario = structuredClone(tls13Handshake);

    updateField(
      scenario,
      "ClientHello",
      "Key Share",
      ""
    );

    expect(
      assessTLS13ClientKeyShare(scenario).status
    ).toBe("UNKNOWN");

  });

  it("uses the second ClientHello after retry", () => {

    const scenario =
      structuredClone(tls13HelloRetryHandshake);

    const clientHellos = scenario.messages.filter(
      message => message.name === "ClientHello"
    );

    const share = clientHellos[1].fields.find(
      field => field.name === "Key Share"
    );

    if (!share) {
      throw new Error("Missing retry key share");
    }

    share.value = "X25519 public key share";

    expect(
      assessTLS13ClientKeyShare(scenario).status
    ).toBe("FAIL");

  });

});


// ==========================================
// 5. TLS 1.2 client key exchange consistency
// ==========================================

describe("TLS 1.2 Client Key Exchange", () => {

  it("detects conflicting key exchange groups", () => {

    const scenario = structuredClone(tls12Handshake);

    updateField(
      scenario,
      "ClientKeyExchange",
      "Selected Key Exchange Group",
      "secp384r1"
    );

    expect(
      assessTLS12ClientKeyExchange(scenario).status
    ).toBe("FAIL");

  });

  it("returns unknown without ClientKeyExchange", () => {

    const scenario = structuredClone(tls12Handshake);

    removeMessage(scenario, "ClientKeyExchange");

    expect(
      assessTLS12ClientKeyExchange(scenario).status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 6. Server key share consistency
// ==========================================

describe("Server Key Share Consistency", () => {

  it("detects an inconsistent TLS 1.3 server share", () => {

    const scenario = structuredClone(tls13Handshake);

    updateField(
      scenario,
      "ServerHello",
      "Server Key Share",
      "secp384r1 public key share"
    );

    expect(
      assessServerKeyShare(scenario).status
    ).toBe("FAIL");

  });

  it("detects an inconsistent TLS 1.2 server share", () => {

    const scenario = structuredClone(tls12Handshake);

    updateField(
      scenario,
      "ServerKeyExchange",
      "Server Public Key Share",
      "secp384r1 public key share"
    );

    expect(
      assessServerKeyShare(scenario).status
    ).toBe("FAIL");

  });

});


// ==========================================
// 7. Assessment integrity
// ==========================================

describe("Consistency Assessment Integrity", () => {

  it("does not mutate the original scenario", () => {

    const original = structuredClone(tls13Handshake);

    assessHandshakeConsistency(tls13Handshake);

    expect(tls13Handshake).toEqual(original);

  });

});
