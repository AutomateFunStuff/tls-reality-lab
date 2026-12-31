import { describe, it, expect } from "vitest";

import {
  assessPQCContext,
  classifyHNDLExposure,
  createPQCContextFindings,
} from "../services/pqcContextEngine";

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

  scenario.id = "test-hybrid-handshake";

  scenario.title = "Hybrid ML-KEM Test Handshake";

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
// 2. Existing Classical Handshake Scenarios
// ==========================================

describe("Classical PQC Context", () => {

  const scenarios = [

    tls13Handshake,

    tls12Handshake,

    tls13MutualHandshake,

    tls12MutualHandshake,

    tls13HelloRetryHandshake,

  ];

  for (const scenario of scenarios) {

    it(`assesses ${scenario.title}`, () => {

      const result = assessPQCContext(
        scenario,
        {
          keyExchange: "CLASSICAL_ONLY",
          authentication: "CLASSICAL_ONLY",
        }
      );

      expect(result.keyExchange).toBe(
        "CLASSICAL_ONLY"
      );

      expect(result.authentication).toBe(
        "CLASSICAL_ONLY"
      );

      expect(result.hndlExposure).toBe(
        "POTENTIAL_EXPOSURE"
      );

      expect(result.keyExchangeBlockers).toEqual([]);

      expect(result.authenticationBlockers).toEqual([]);

    });

  }

});


// ==========================================
// 3. HNDL Classification
// ==========================================

describe("HNDL Exposure Classification", () => {

  it("identifies classical exposure", () => {

    expect(
      classifyHNDLExposure("CLASSICAL_ONLY")
    ).toBe("POTENTIAL_EXPOSURE");

  });

  it("identifies conditional hybrid mitigation", () => {

    expect(
      classifyHNDLExposure("HYBRID")
    ).toBe("MITIGATED_BY_HYBRID");

  });

  it("identifies conditional post-quantum mitigation", () => {

    expect(
      classifyHNDLExposure("POST_QUANTUM")
    ).toBe("MITIGATED_BY_PQC");

  });

  it("preserves unknown exposure", () => {

    expect(
      classifyHNDLExposure("UNKNOWN")
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 4. Hybrid Key Exchange Consistency
// ==========================================

describe("Hybrid PQC Context", () => {

  it("preserves hybrid readiness for consistent metadata", () => {

    const scenario = createHybridScenario();

    const result = assessPQCContext(
      scenario,
      {
        keyExchange: "HYBRID",
        authentication: "CLASSICAL_ONLY",
      }
    );

    expect(result.keyExchange).toBe("HYBRID");

    expect(result.authentication).toBe(
      "CLASSICAL_ONLY"
    );

    expect(result.hndlExposure).toBe(
      "MITIGATED_BY_HYBRID"
    );

    expect(result.keyExchangeBlockers).toEqual([]);

  });

  it("rejects hybrid mitigation when key share metadata conflicts", () => {

    const scenario = createHybridScenario();

    updateField(
      scenario,
      "ClientHello",
      "CLIENT",
      "Key Share",
      "X25519 public key share"
    );

    const result = assessPQCContext(
      scenario,
      {
        keyExchange: "HYBRID",
        authentication: "CLASSICAL_ONLY",
      }
    );

    expect(result.keyExchange).toBe("UNKNOWN");

    expect(result.hndlExposure).toBe("UNKNOWN");

    expect(result.keyExchangeBlockers).toContain(
      "consistency:tls13-client-key-share-consistency"
    );

  });

});


// ==========================================
// 5. Authentication Independence
// ==========================================

describe("Independent Authentication Readiness", () => {

  it("does not upgrade classical authentication when key exchange is hybrid", () => {

    const scenario = createHybridScenario();

    const result = assessPQCContext(
      scenario,
      {
        keyExchange: "HYBRID",
        authentication: "CLASSICAL_ONLY",
      }
    );

    expect(result.keyExchange).toBe("HYBRID");

    expect(result.authentication).toBe(
      "CLASSICAL_ONLY"
    );

  });

  it("isolates incompatible authentication metadata", () => {

    const scenario = createHybridScenario();

    updateField(
      scenario,
      "Certificate",
      "SERVER",
      "Public Key Algorithm",
      "RSA 2048"
    );

    const result = assessPQCContext(
      scenario,
      {
        keyExchange: "HYBRID",
        authentication: "CLASSICAL_ONLY",
      }
    );

    expect(result.authentication).toBe("UNKNOWN");

    expect(result.authenticationBlockers).toContain(
      "authentication:server-authentication-compatibility"
    );

    expect(result.keyExchange).toBe("HYBRID");

  });

});


// ==========================================
// 6. Missing Metadata
// ==========================================

describe("Missing PQC Metadata", () => {

  it("returns unknown when selected group metadata is unavailable", () => {

    const scenario = createHybridScenario();

    updateField(
      scenario,
      "ServerHello",
      "SERVER",
      "Selected Key Exchange Group",
      ""
    );

    const result = assessPQCContext(
      scenario,
      {
        keyExchange: "HYBRID",
        authentication: "CLASSICAL_ONLY",
      }
    );

    expect(result.keyExchange).toBe("UNKNOWN");

    expect(result.hndlExposure).toBe("UNKNOWN");

    expect(result.keyExchangeBlockers).toContain(
      "negotiation:key-exchange"
    );

  });

});


// ==========================================
// 7. Findings and Assessment Integrity
// ==========================================

describe("PQC Findings and Integrity", () => {

  it("generates consistent findings without modifying the scenario", () => {

    const scenario = createHybridScenario();

    const original = structuredClone(scenario);

    const result = assessPQCContext(
      scenario,
      {
        keyExchange: "HYBRID",
        authentication: "CLASSICAL_ONLY",
      }
    );

    const findings =
      createPQCContextFindings(
        scenario,
        result
      );

    expect(findings).toHaveLength(2);

    const keyExchange = findings.find(
      item => item.id === "pqc-key-exchange-context"
    );

    const authentication = findings.find(
      item => item.id === "pqc-authentication-context"
    );

    expect(keyExchange?.status).toBe("PASS");

    expect(keyExchange?.observedValue).toBe("HYBRID");

    expect(authentication?.status).toBe("WARNING");

    expect(authentication?.observedValue).toBe(
      "CLASSICAL_ONLY"
    );

    expect(scenario).toEqual(original);

  });

});
