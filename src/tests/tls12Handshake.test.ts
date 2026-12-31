
import { describe, expect, it } from "vitest";

import {
  tls12Handshake,
} from "../data/tls12Handshake";

import {
  tls13Handshake,
} from "../data/tls13Handshake";


function getMessage(name: string) {

  const message =
    tls12Handshake.messages.find(
      item => item.name === name
    );

  if (!message) {

    throw new Error(
      `Message not found: ${name}`
    );

  }

  return message;

}


function getField(
  messageName: string,
  fieldName: string
) {

  return getMessage(messageName)
    .fields.find(
      field => field.name === fieldName
    )?.value;

}


// ==========================================
// Scenario metadata
// ==========================================

describe("TLS 1.2 Scenario Metadata", () => {

  it("identifies TLS 1.2", () => {

    expect(tls12Handshake.version)
      .toBe("TLS 1.2");

  });


  it("identifies the simulated source", () => {

    expect(tls12Handshake.source)
      .toBe("SIMULATED");

  });


  it("has a unique scenario identifier", () => {

    expect(tls12Handshake.id)
      .not.toBe(tls13Handshake.id);

  });


  it("contains ten protocol messages", () => {

    expect(tls12Handshake.messages)
      .toHaveLength(10);

  });


  it("uses sequential message identifiers", () => {

    expect(
      tls12Handshake.messages.map(
        message => message.id
      )
    ).toEqual([
      1, 2, 3, 4, 5,
      6, 7, 8, 9, 10,
    ]);

  });

});


// ==========================================
// Handshake ordering
// ==========================================

describe("TLS 1.2 Message Ordering", () => {

  it("preserves the full handshake sequence", () => {

    expect(
      tls12Handshake.messages.map(
        message => message.name
      )
    ).toEqual([

      "ClientHello",
      "ServerHello",
      "Certificate",
      "ServerKeyExchange",
      "ServerHelloDone",
      "ClientKeyExchange",
      "ChangeCipherSpec",
      "Finished",
      "ChangeCipherSpec",
      "Finished",

    ]);

  });


  it("starts with a client message", () => {

    expect(
      tls12Handshake.messages[0].sender
    ).toBe("CLIENT");

  });


  it("ends with a server message", () => {

    expect(
      tls12Handshake.messages[9].sender
    ).toBe("SERVER");

  });


  it("contains two ChangeCipherSpec messages", () => {

    expect(
      tls12Handshake.messages.filter(
        message =>
          message.name === "ChangeCipherSpec"
      )
    ).toHaveLength(2);

  });


  it("contains two Finished messages", () => {

    expect(
      tls12Handshake.messages.filter(
        message => message.name === "Finished"
      )
    ).toHaveLength(2);

  });


  it("sends the client Finished first", () => {

    const messages =
      tls12Handshake.messages.filter(
        message => message.name === "Finished"
      );

    expect(
      messages.map(message => message.sender)
    ).toEqual(["CLIENT", "SERVER"]);

  });


  it("does not request client authentication", () => {

    expect(
      tls12Handshake.messages.some(
        message =>
          message.name === "CertificateRequest"
      )
    ).toBe(false);

  });


  it("does not include CertificateVerify", () => {

    expect(
      tls12Handshake.messages.some(
        message =>
          message.name === "CertificateVerify"
      )
    ).toBe(false);

  });


  it("does not include EncryptedExtensions", () => {

    expect(
      tls12Handshake.messages.some(
        message =>
          message.name === "EncryptedExtensions"
      )
    ).toBe(false);

  });

});


// ==========================================
// Record protection boundaries
// ==========================================

describe("TLS 1.2 Record Protection", () => {

  it.each([

    "ClientHello",
    "ServerHello",
    "Certificate",
    "ServerKeyExchange",
    "ServerHelloDone",
    "ClientKeyExchange",

  ])(
    "%s is plaintext",
    messageName => {

      expect(
        getMessage(messageName).protection
      ).toBe("PLAINTEXT");

    }
  );


  it("protects both Finished messages", () => {

    const messages =
      tls12Handshake.messages.filter(
        message => message.name === "Finished"
      );

    expect(
      messages.every(
        message =>
          message.protection === "ENCRYPTED"
      )
    ).toBe(true);

  });


  it("sends initial ChangeCipherSpec messages in plaintext", () => {

    const messages =
      tls12Handshake.messages.filter(
        message =>
          message.name === "ChangeCipherSpec"
      );

    expect(
      messages.every(
        message =>
          message.protection === "PLAINTEXT"
      )
    ).toBe(true);

  });


  it("contains eight plaintext messages", () => {

    expect(
      tls12Handshake.messages.filter(
        message =>
          message.protection === "PLAINTEXT"
      )
    ).toHaveLength(8);

  });


  it("contains two encrypted messages", () => {

    expect(
      tls12Handshake.messages.filter(
        message =>
          message.protection === "ENCRYPTED"
      )
    ).toHaveLength(2);

  });

});


// ==========================================
// Negotiation metadata
// ==========================================

describe("TLS 1.2 Negotiation Metadata", () => {

  it("selects an offered protocol version", () => {

    const offered =
      getField(
        "ClientHello",
        "Supported Versions"
      )?.split(",").map(
        value => value.trim()
      );

    const selected =
      getField(
        "ServerHello",
        "Selected Version"
      );

    expect(offered).toContain(selected);

  });


  it("selects an offered cipher suite", () => {

    const offered =
      getField(
        "ClientHello",
        "Cipher Suites"
      )?.split(",").map(
        value => value.trim()
      );

    const selected =
      getField(
        "ServerHello",
        "Selected Cipher Suite"
      );

    expect(offered).toContain(selected);

  });


  it("selects an offered elliptic curve group", () => {

    const offered =
      getField(
        "ClientHello",
        "Supported Groups"
      )?.split(",").map(
        value => value.trim()
      );

    const selected =
      getField(
        "ServerKeyExchange",
        "Selected Key Exchange Group"
      );

    expect(offered).toContain(selected);

  });


  it("selects an offered signature algorithm", () => {

    const offered =
      getField(
        "ClientHello",
        "Signature Algorithms"
      )?.split(",").map(
        value => value.trim()
      );

    const selected =
      getField(
        "ServerKeyExchange",
        "Signature Scheme"
      );

    expect(offered).toContain(selected);

  });


  it("selects an offered application protocol", () => {

    const offered =
      getField(
        "ClientHello",
        "ALPN"
      )?.split(",").map(
        value => value.trim()
      );

    const selected =
      getField(
        "ServerHello",
        "Selected ALPN"
      );

    expect(offered).toContain(selected);

  });


  it("uses consistent ECDHE groups", () => {

    expect(
      getField(
        "ClientKeyExchange",
        "Selected Key Exchange Group"
      )
    ).toBe(
      getField(
        "ServerKeyExchange",
        "Selected Key Exchange Group"
      )
    );

  });


  it("uses RSA certificate authentication", () => {

    expect(
      getField(
        "Certificate",
        "Public Key Algorithm"
      )
    ).toBe("RSA 2048");

  });


  it("disables TLS compression", () => {

    expect(
      getField(
        "ServerHello",
        "Compression Method"
      )
    ).toBe("null");

  });

});


// ==========================================
// Metadata integrity
// ==========================================

describe("TLS 1.2 Metadata Integrity", () => {

  it("includes RFC references for every message", () => {

    expect(
      tls12Handshake.messages.every(
        message =>
          message.rfcReference.startsWith(
            "https://www.rfc-editor.org/"
          )
      )
    ).toBe(true);

  });


  it("includes explanatory metadata", () => {

    expect(
      tls12Handshake.messages.every(
        message =>
          message.summary.length > 0 &&
          message.explanation.length > 0 &&
          message.fields.length > 0
      )
    ).toBe(true);

  });


  it("uses different sender and receiver endpoints", () => {

    expect(
      tls12Handshake.messages.every(
        message =>
          message.sender !== message.receiver
      )
    ).toBe(true);

  });


  it("does not contain duplicate fields within a message", () => {

    for (
      const message of tls12Handshake.messages
    ) {

      const names = new Set(
        message.fields.map(
          field => field.name
        )
      );

      expect(names.size)
        .toBe(message.fields.length);

    }

  });


  it("is serializable", () => {

    expect(
      JSON.parse(
        JSON.stringify(tls12Handshake)
      )
    ).toEqual(tls12Handshake);

  });

});
