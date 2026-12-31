
import {
  describe,
  expect,
  it,
} from "vitest";

import {
  tls13HelloRetryHandshake,
} from "../data/tls13HelloRetryHandshake";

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

import type {
  HandshakeMessage,
} from "../types/handshake";


const scenario = tls13HelloRetryHandshake;

const initialHello = scenario.messages[0];

const retryRequest = scenario.messages[1];

const retryHello = scenario.messages[2];

const finalHello = scenario.messages[3];


function getField(
  message: HandshakeMessage,
  name: string
): string | undefined {

  return message.fields.find(
    field => field.name === name
  )?.value;

}


function getValues(
  message: HandshakeMessage,
  name: string
): string[] {

  return (
    getField(message, name) ?? ""
  )
    .split(",")
    .map(value => value.trim())
    .filter(Boolean);

}


// ==========================================
// 1. Scenario metadata — 5 tests
// ==========================================

describe("TLS 1.3 HRR Scenario Metadata", () => {

  it("identifies TLS 1.3", () => {

    expect(scenario.version)
      .toBe("TLS 1.3");

  });

  it("identifies the simulated source", () => {

    expect(scenario.source)
      .toBe("SIMULATED");

  });

  it("uses a unique scenario identifier", () => {

    expect([

      tls13Handshake.id,

      tls12Handshake.id,

      tls13MutualHandshake.id,

      tls12MutualHandshake.id,

    ]).not.toContain(scenario.id);

  });

  it("contains nine protocol messages", () => {

    expect(scenario.messages)
      .toHaveLength(9);

  });

  it("uses sequential identifiers", () => {

    expect(
      scenario.messages.map(
        message => message.id
      )
    ).toEqual([
      1, 2, 3, 4, 5,
      6, 7, 8, 9,
    ]);

  });

});


// ==========================================
// 2. Message ordering — 8 tests
// ==========================================

describe("TLS 1.3 HRR Message Ordering", () => {

  it("preserves the full message sequence", () => {

    expect(
      scenario.messages.map(
        message =>
          `${message.sender}:${message.name}`
      )
    ).toEqual([

      "CLIENT:ClientHello",
      "SERVER:HelloRetryRequest",
      "CLIENT:ClientHello",
      "SERVER:ServerHello",
      "SERVER:EncryptedExtensions",
      "SERVER:Certificate",
      "SERVER:CertificateVerify",
      "SERVER:Finished",
      "CLIENT:Finished",

    ]);

  });

  it("contains two ClientHello messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.name === "ClientHello"
      )
    ).toHaveLength(2);

  });

  it("contains exactly one HelloRetryRequest", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.name === "HelloRetryRequest"
      )
    ).toHaveLength(1);

  });

  it("contains one final ServerHello", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.name === "ServerHello"
      )
    ).toHaveLength(1);

  });

  it("sends HRR from the server", () => {

    expect(retryRequest.sender)
      .toBe("SERVER");

  });

  it("sends the retry ClientHello from the client", () => {

    expect(retryHello.sender)
      .toBe("CLIENT");

  });

  it("sends final ServerHello after retry ClientHello", () => {

    expect(finalHello.id)
      .toBeGreaterThan(retryHello.id);

  });

  it("ends with client Finished", () => {

    expect(
      scenario.messages[8].name
    ).toBe("Finished");

    expect(
      scenario.messages[8].sender
    ).toBe("CLIENT");

  });

});


// ==========================================
// 3. Retry consistency — 12 tests
// ==========================================

describe("TLS 1.3 HRR Negotiation Consistency", () => {

  it("initially supplies X25519", () => {

    expect(
      getField(initialHello, "Key Share")
    ).toBe("X25519 public key share");

  });

  it("requests secp256r1", () => {

    expect(
      getField(
        retryRequest,
        "Requested Key Exchange Group"
      )
    ).toBe("secp256r1");

  });

  it("requests an originally supported group", () => {

    expect(
      getValues(
        initialHello,
        "Supported Groups"
      )
    ).toContain(
      getField(
        retryRequest,
        "Requested Key Exchange Group"
      )
    );

  });

  it("requests a group not initially supplied", () => {

    const requested = getField(
      retryRequest,
      "Requested Key Exchange Group"
    );

    expect(
      getField(initialHello, "Key Share")
    ).not.toBe(
      `${requested} public key share`
    );

  });

  it("supplies the requested retry key share", () => {

    const requested = getField(
      retryRequest,
      "Requested Key Exchange Group"
    );

    expect(
      getField(retryHello, "Key Share")
    ).toBe(
      `${requested} public key share`
    );

  });

  it("selects the requested group in final ServerHello", () => {

    expect(
      getField(
        finalHello,
        "Selected Key Exchange Group"
      )
    ).toBe(
      getField(
        retryRequest,
        "Requested Key Exchange Group"
      )
    );

  });

  it("selects a consistent server key share", () => {

    const selected = getField(
      finalHello,
      "Selected Key Exchange Group"
    );

    expect(
      getField(finalHello, "Server Key Share")
    ).toBe(
      `${selected} public key share`
    );

  });

  it("selects an originally offered cipher suite", () => {

    expect(
      getValues(
        initialHello,
        "Cipher Suites"
      )
    ).toContain(
      getField(
        retryRequest,
        "Selected Cipher Suite"
      )
    );

  });

  it("preserves the HRR cipher suite selection", () => {

    expect(
      getField(
        finalHello,
        "Selected Cipher Suite"
      )
    ).toBe(
      getField(
        retryRequest,
        "Selected Cipher Suite"
      )
    );

  });

  it("preserves the selected protocol version", () => {

    expect(
      getField(
        finalHello,
        "Selected Version"
      )
    ).toBe(
      getField(
        retryRequest,
        "Selected Version"
      )
    );

  });

  it("uses the ServerHello encoding for HRR", () => {

    expect(
      getField(
        retryRequest,
        "Message Encoding"
      )
    ).toBe("ServerHello");

  });

  it("adds one network round trip", () => {

    expect(
      getField(
        retryRequest,
        "Additional Round Trips"
      )
    ).toBe("1");

  });

});


// ==========================================
// 4. ClientHello preservation — 6 tests
// ==========================================

describe("TLS 1.3 Retry ClientHello Preservation", () => {

  it.each([

    "Supported Versions",

    "Cipher Suites",

    "Supported Groups",

    "Signature Algorithms",

    "SNI",

    "ALPN",

  ])(
    "preserves %s",
    fieldName => {

      const original = getField(
        initialHello,
        fieldName
      );

      expect(original).toBeDefined();

      expect(
        getField(
          retryHello,
          fieldName
        )
      ).toBe(original);

    }
  );

});


// ==========================================
// 5. Record protection — 5 tests
// ==========================================

describe("TLS 1.3 HRR Record Protection", () => {

  it("contains four plaintext messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.protection === "PLAINTEXT"
      )
    ).toHaveLength(4);

  });

  it("contains five encrypted messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.protection === "ENCRYPTED"
      )
    ).toHaveLength(5);

  });

  it("sends HelloRetryRequest in plaintext", () => {

    expect(retryRequest.protection)
      .toBe("PLAINTEXT");

  });

  it("protects every message after final ServerHello", () => {

    expect(
      scenario.messages
        .slice(4)
        .every(
          message =>
            message.protection === "ENCRYPTED"
        )
    ).toBe(true);

  });

  it("protects both Finished messages", () => {

    const finished =
      scenario.messages.filter(
        message =>
          message.name === "Finished"
      );

    expect(finished).toHaveLength(2);

    expect(
      finished.every(
        message =>
          message.protection === "ENCRYPTED"
      )
    ).toBe(true);

  });

});


// ==========================================
// 6. Regression integrity — 4 tests
// ==========================================

describe("TLS 1.3 HRR Regression Integrity", () => {

  it("preserves the original TLS 1.3 scenario", () => {

    expect(tls13Handshake.messages)
      .toHaveLength(7);

    expect(
      tls13Handshake.messages.some(
        message =>
          message.name === "HelloRetryRequest"
      )
    ).toBe(false);

    expect(
      getField(
        tls13Handshake.messages[1],
        "Selected Key Exchange Group"
      )
    ).toBe("X25519");

  });

  it("does not share ClientHello field references", () => {

    expect(initialHello.fields)
      .not.toBe(retryHello.fields);

    expect(initialHello.fields)
      .not.toBe(
        tls13Handshake.messages[0].fields
      );

    expect(
      initialHello.fields[0]
    ).not.toBe(
      retryHello.fields[0]
    );

  });

  it("includes RFC references for every message", () => {

    expect(
      scenario.messages.every(
        message =>
          message.rfcReference.startsWith(
            "https://www.rfc-editor.org/"
          )
      )
    ).toBe(true);

  });

  it("is serializable", () => {

    expect(
      JSON.parse(
        JSON.stringify(scenario)
      )
    ).toEqual(scenario);

  });

});
