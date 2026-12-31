
import {
  describe,
  expect,
  it,
} from "vitest";

import {
  tls12MutualHandshake,
} from "../data/tls12MutualHandshake";

import {
  tls12Handshake,
} from "../data/tls12Handshake";

import {
  tls13Handshake,
} from "../data/tls13Handshake";

import {
  tls13MutualHandshake,
} from "../data/tls13MutualHandshake";

import type {
  Endpoint,
} from "../types/handshake";


const scenario = tls12MutualHandshake;


function getMessage(
  name: string,
  sender: Endpoint
) {

  const message = scenario.messages.find(
    item =>
      item.name === name &&
      item.sender === sender
  );

  if (!message) {
    throw new Error(
      `Missing message: ${name} (${sender})`
    );
  }

  return message;

}


function getField(
  name: string,
  sender: Endpoint,
  fieldName: string
) {

  return getMessage(name, sender)
    .fields.find(
      field => field.name === fieldName
    )?.value;

}


// ==========================================
// 1. Scenario metadata — 5 tests
// ==========================================

describe("TLS 1.2 mTLS Scenario Metadata", () => {

  it("identifies TLS 1.2", () => {

    expect(scenario.version)
      .toBe("TLS 1.2");

  });

  it("identifies the simulated source", () => {

    expect(scenario.source)
      .toBe("SIMULATED");

  });

  it("uses a unique scenario identifier", () => {

    expect([
      tls12Handshake.id,
      tls13Handshake.id,
      tls13MutualHandshake.id,
    ]).not.toContain(scenario.id);

  });

  it("contains thirteen protocol messages", () => {

    expect(scenario.messages)
      .toHaveLength(13);

  });

  it("uses sequential message identifiers", () => {

    expect(
      scenario.messages.map(
        message => message.id
      )
    ).toEqual([
      1, 2, 3, 4, 5, 6, 7,
      8, 9, 10, 11, 12, 13,
    ]);

  });

});


// ==========================================
// 2. Message ordering — 9 tests
// ==========================================

describe("TLS 1.2 mTLS Message Ordering", () => {

  it("preserves the complete message sequence", () => {

    expect(
      scenario.messages.map(
        message =>
          `${message.sender}:${message.name}`
      )
    ).toEqual([

      "CLIENT:ClientHello",
      "SERVER:ServerHello",
      "SERVER:Certificate",
      "SERVER:ServerKeyExchange",
      "SERVER:CertificateRequest",
      "SERVER:ServerHelloDone",
      "CLIENT:Certificate",
      "CLIENT:ClientKeyExchange",
      "CLIENT:CertificateVerify",
      "CLIENT:ChangeCipherSpec",
      "CLIENT:Finished",
      "SERVER:ChangeCipherSpec",
      "SERVER:Finished",

    ]);

  });

  it("contains two certificate messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.name === "Certificate"
      )
    ).toHaveLength(2);

  });

  it("contains one CertificateRequest", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.name === "CertificateRequest"
      )
    ).toHaveLength(1);

  });

  it("contains only client CertificateVerify", () => {

    expect(
      scenario.messages
        .filter(
          message =>
            message.name === "CertificateVerify"
        )
        .map(message => message.sender)
    ).toEqual(["CLIENT"]);

  });

  it("contains two ChangeCipherSpec messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.name === "ChangeCipherSpec"
      )
    ).toHaveLength(2);

  });

  it("contains two Finished messages", () => {

    expect(
      scenario.messages.filter(
        message => message.name === "Finished"
      )
    ).toHaveLength(2);

  });

  it("sends client Finished before server Finished", () => {

    expect(
      getMessage("Finished", "CLIENT").id
    ).toBeLessThan(
      getMessage("Finished", "SERVER").id
    );

  });

  it("sends client CertificateVerify after ClientKeyExchange", () => {

    expect(
      getMessage(
        "CertificateVerify",
        "CLIENT"
      ).id
    ).toBeGreaterThan(
      getMessage(
        "ClientKeyExchange",
        "CLIENT"
      ).id
    );

  });

  it("does not include EncryptedExtensions", () => {

    expect(
      scenario.messages.some(
        message =>
          message.name === "EncryptedExtensions"
      )
    ).toBe(false);

  });

});


// ==========================================
// 3. Record protection — 7 tests
// ==========================================

describe("TLS 1.2 mTLS Record Protection", () => {

  it("contains eleven plaintext messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.protection === "PLAINTEXT"
      )
    ).toHaveLength(11);

  });

  it("contains two encrypted messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.protection === "ENCRYPTED"
      )
    ).toHaveLength(2);

  });

  it("sends the server certificate in plaintext", () => {

    expect(
      getMessage(
        "Certificate",
        "SERVER"
      ).protection
    ).toBe("PLAINTEXT");

  });

  it("sends the client certificate in plaintext", () => {

    expect(
      getMessage(
        "Certificate",
        "CLIENT"
      ).protection
    ).toBe("PLAINTEXT");

  });

  it("sends CertificateRequest in plaintext", () => {

    expect(
      getMessage(
        "CertificateRequest",
        "SERVER"
      ).protection
    ).toBe("PLAINTEXT");

  });

  it("sends client CertificateVerify in plaintext", () => {

    expect(
      getMessage(
        "CertificateVerify",
        "CLIENT"
      ).protection
    ).toBe("PLAINTEXT");

  });

  it("protects both Finished messages", () => {

    expect(
      scenario.messages
        .filter(
          message => message.name === "Finished"
        )
        .every(
          message =>
            message.protection === "ENCRYPTED"
        )
    ).toBe(true);

  });

});


// ==========================================
// 4. CertificateRequest — 4 tests
// ==========================================

describe("TLS 1.2 CertificateRequest", () => {

  it("advertises RSA and ECDSA certificate types", () => {

    expect(
      getField(
        "CertificateRequest",
        "SERVER",
        "Certificate Types"
      )
    ).toBe("rsa_sign, ecdsa_sign");

  });

  it("requires client authentication by policy", () => {

    expect(
      getField(
        "CertificateRequest",
        "SERVER",
        "Client Authentication Policy"
      )
    ).toBe("Required");

  });

  it("advertises acceptable signature algorithms", () => {

    expect(
      getField(
        "CertificateRequest",
        "SERVER",
        "Signature Algorithms"
      )
    ).toContain("ecdsa_secp256r1_sha256");

  });

  it("includes a certificate authority preference", () => {

    expect(
      getField(
        "CertificateRequest",
        "SERVER",
        "Certificate Authorities"
      )
    ).toBe(
      "TLS Reality Lab Client Issuing CA"
    );

  });

});


// ==========================================
// 5. Mutual authentication — 9 tests
// ==========================================

describe("TLS 1.2 Mutual Authentication", () => {

  it("uses RSA server authentication", () => {

    expect(
      getField(
        "ServerKeyExchange",
        "SERVER",
        "Signature Scheme"
      )
    ).toBe("rsa_pkcs1_sha256");

  });

  it("uses ECDSA client authentication", () => {

    expect(
      getField(
        "CertificateVerify",
        "CLIENT",
        "Signature Scheme"
      )
    ).toBe("ecdsa_secp256r1_sha256");

  });

  it("selects an offered server signature algorithm", () => {

    const offered = getField(
      "ClientHello",
      "CLIENT",
      "Signature Algorithms"
    )?.split(",").map(
      value => value.trim()
    );

    expect(offered).toContain(
      getField(
        "ServerKeyExchange",
        "SERVER",
        "Signature Scheme"
      )
    );

  });

  it("selects an accepted client signature algorithm", () => {

    const accepted = getField(
      "CertificateRequest",
      "SERVER",
      "Signature Algorithms"
    )?.split(",").map(
      value => value.trim()
    );

    expect(accepted).toContain(
      getField(
        "CertificateVerify",
        "CLIENT",
        "Signature Scheme"
      )
    );

  });

  it("uses an RSA server certificate", () => {

    expect(
      getField(
        "Certificate",
        "SERVER",
        "Public Key Algorithm"
      )
    ).toBe("RSA 2048");

  });

  it("uses an elliptic curve client certificate", () => {

    expect(
      getField(
        "Certificate",
        "CLIENT",
        "Public Key Algorithm"
      )
    ).toBe("Elliptic Curve P-256");

  });

  it("includes clientAuth extended key usage", () => {

    expect(
      getField(
        "Certificate",
        "CLIENT",
        "Extended Key Usage"
      )
    ).toBe("clientAuth");

  });

  it("includes digitalSignature key usage", () => {

    expect(
      getField(
        "Certificate",
        "CLIENT",
        "Key Usage"
      )
    ).toBe("digitalSignature");

  });

  it("preserves the RSA-authenticated server cipher suite", () => {

    expect(
      getField(
        "ServerHello",
        "SERVER",
        "Selected Cipher Suite"
      )
    ).toBe(
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    );

  });

});


// ==========================================
// 6. Regression and integrity — 6 tests
// ==========================================

describe("TLS 1.2 mTLS Regression Integrity", () => {

  it("preserves the original TLS 1.2 scenario", () => {

    expect(tls12Handshake.messages)
      .toHaveLength(10);

    expect(
      tls12Handshake.messages.some(
        message =>
          message.name === "CertificateRequest"
      )
    ).toBe(false);

  });

  it("does not modify original ServerHelloDone", () => {

    const original =
      tls12Handshake.messages.find(
        message =>
          message.name === "ServerHelloDone"
      );

    expect(
      original?.fields.find(
        field =>
          field.name ===
          "Client Certificate Authentication"
      )?.value
    ).toBe("Not requested");

  });

  it("does not share original ClientHello references", () => {

    expect(
      scenario.messages[0]
    ).not.toBe(
      tls12Handshake.messages[0]
    );

    expect(
      scenario.messages[0].fields
    ).not.toBe(
      tls12Handshake.messages[0].fields
    );

  });

  it("preserves the original server Finished metadata", () => {

    const original =
      tls12Handshake.messages.find(
        message =>
          message.name === "Finished" &&
          message.sender === "SERVER"
      );

    expect(
      original?.fields.some(
        field =>
          field.name ===
          "Client Certificate Authentication"
      )
    ).toBe(false);

  });

  it("includes RFC references for all messages", () => {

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
