
import {
  describe,
  expect,
  it,
} from "vitest";

import {
  tls13MutualHandshake,
} from "../data/tls13MutualHandshake";

import {
  tls13Handshake,
} from "../data/tls13Handshake";

import {
  tls12Handshake,
} from "../data/tls12Handshake";

import type {
  Endpoint,
} from "../types/handshake";


const scenario = tls13MutualHandshake;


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

describe("TLS 1.3 mTLS Scenario Metadata", () => {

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
    ]).not.toContain(scenario.id);

  });

  it("contains ten messages", () => {

    expect(scenario.messages)
      .toHaveLength(10);

  });

  it("uses sequential message identifiers", () => {

    expect(
      scenario.messages.map(
        message => message.id
      )
    ).toEqual([
      1, 2, 3, 4, 5,
      6, 7, 8, 9, 10,
    ]);

  });

});


// ==========================================
// 2. Message ordering — 8 tests
// ==========================================

describe("TLS 1.3 mTLS Message Ordering", () => {

  it("preserves the complete message sequence", () => {

    expect(
      scenario.messages.map(
        message =>
          `${message.sender}:${message.name}`
      )
    ).toEqual([

      "CLIENT:ClientHello",
      "SERVER:ServerHello",
      "SERVER:EncryptedExtensions",
      "SERVER:CertificateRequest",
      "SERVER:Certificate",
      "SERVER:CertificateVerify",
      "SERVER:Finished",
      "CLIENT:Certificate",
      "CLIENT:CertificateVerify",
      "CLIENT:Finished",

    ]);

  });

  it("includes one CertificateRequest", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.name === "CertificateRequest"
      )
    ).toHaveLength(1);

  });

  it("includes two Certificate messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.name === "Certificate"
      )
    ).toHaveLength(2);

  });

  it("includes two CertificateVerify messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.name === "CertificateVerify"
      )
    ).toHaveLength(2);

  });

  it("includes two Finished messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.name === "Finished"
      )
    ).toHaveLength(2);

  });

  it("requests authentication before the server certificate", () => {

    expect(
      getMessage(
        "CertificateRequest",
        "SERVER"
      ).id
    ).toBeLessThan(
      getMessage(
        "Certificate",
        "SERVER"
      ).id
    );

  });

  it("sends the client certificate after server Finished", () => {

    expect(
      getMessage(
        "Certificate",
        "CLIENT"
      ).id
    ).toBeGreaterThan(
      getMessage(
        "Finished",
        "SERVER"
      ).id
    );

  });

  it("ends with client Finished", () => {

    expect(
      scenario.messages[9].name
    ).toBe("Finished");

    expect(
      scenario.messages[9].sender
    ).toBe("CLIENT");

  });

});


// ==========================================
// 3. Record protection — 6 tests
// ==========================================

describe("TLS 1.3 mTLS Record Protection", () => {

  it("contains two plaintext messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.protection === "PLAINTEXT"
      )
    ).toHaveLength(2);

  });

  it("contains eight encrypted messages", () => {

    expect(
      scenario.messages.filter(
        message =>
          message.protection === "ENCRYPTED"
      )
    ).toHaveLength(8);

  });

  it("protects CertificateRequest", () => {

    expect(
      getMessage(
        "CertificateRequest",
        "SERVER"
      ).protection
    ).toBe("ENCRYPTED");

  });

  it("protects both certificate messages", () => {

    expect(
      scenario.messages
        .filter(
          message =>
            message.name === "Certificate"
        )
        .every(
          message =>
            message.protection === "ENCRYPTED"
        )
    ).toBe(true);

  });

  it("protects both authentication signatures", () => {

    expect(
      scenario.messages
        .filter(
          message =>
            message.name === "CertificateVerify"
        )
        .every(
          message =>
            message.protection === "ENCRYPTED"
        )
    ).toBe(true);

  });

  it("protects both Finished messages", () => {

    expect(
      scenario.messages
        .filter(
          message =>
            message.name === "Finished"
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

describe("TLS 1.3 CertificateRequest", () => {

  it("uses an empty initial request context", () => {

    expect(
      getField(
        "CertificateRequest",
        "SERVER",
        "Certificate Request Context"
      )
    ).toBe("Empty");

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

  it("advertises acceptable signature schemes", () => {

    expect(
      getField(
        "CertificateRequest",
        "SERVER",
        "Signature Algorithms"
      )
    ).toContain("rsa_pss_rsae_sha256");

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
// 5. Mutual authentication — 10 tests
// ==========================================

describe("TLS 1.3 Mutual Authentication", () => {

  it("uses ECDSA server authentication", () => {

    expect(
      getField(
        "CertificateVerify",
        "SERVER",
        "Signature Scheme"
      )
    ).toBe("ecdsa_secp256r1_sha256");

  });

  it("uses RSA client authentication", () => {

    expect(
      getField(
        "CertificateVerify",
        "CLIENT",
        "Signature Scheme"
      )
    ).toBe("rsa_pss_rsae_sha256");

  });

  it("selects an offered server authentication scheme", () => {

    const offered = getField(
      "ClientHello",
      "CLIENT",
      "Signature Algorithms"
    )?.split(",").map(
      value => value.trim()
    );

    expect(offered).toContain(
      getField(
        "CertificateVerify",
        "SERVER",
        "Signature Scheme"
      )
    );

  });

  it("selects an accepted client authentication scheme", () => {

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

  it("uses different client and server authentication schemes", () => {

    expect(
      getField(
        "CertificateVerify",
        "CLIENT",
        "Signature Scheme"
      )
    ).not.toBe(
      getField(
        "CertificateVerify",
        "SERVER",
        "Signature Scheme"
      )
    );

  });

  it("uses an RSA client certificate", () => {

    expect(
      getField(
        "Certificate",
        "CLIENT",
        "Public Key Algorithm"
      )
    ).toBe("RSA 2048");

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

  it("echoes the certificate request context", () => {

    expect(
      getField(
        "Certificate",
        "CLIENT",
        "Certificate Request Context"
      )
    ).toBe(
      getField(
        "CertificateRequest",
        "SERVER",
        "Certificate Request Context"
      )
    );

  });

  it("uses the client authentication signature context", () => {

    expect(
      getField(
        "CertificateVerify",
        "CLIENT",
        "Signature Context"
      )
    ).toBe(
      "TLS 1.3, client CertificateVerify"
    );

  });

});


// ==========================================
// 6. Regression and integrity — 7 tests
// ==========================================

describe("TLS 1.3 mTLS Regression Integrity", () => {

  it("preserves the original TLS 1.3 scenario", () => {

    expect(tls13Handshake.messages)
      .toHaveLength(7);

    expect(
      tls13Handshake.messages.some(
        message =>
          message.name === "CertificateRequest"
      )
    ).toBe(false);

  });

  it("does not modify the original client Finished", () => {

    const original =
      tls13Handshake.messages.find(
        message =>
          message.name === "Finished" &&
          message.sender === "CLIENT"
      );

    expect(
      original?.fields.find(
        field =>
          field.name ===
          "Client Certificate Authentication"
      )?.value
    ).toBe("Not requested");

  });

  it("does not share ClientHello object references", () => {

    expect(
      scenario.messages[0]
    ).not.toBe(
      tls13Handshake.messages[0]
    );

    expect(
      scenario.messages[0].fields
    ).not.toBe(
      tls13Handshake.messages[0].fields
    );

  });

  it("preserves negotiated server cipher metadata", () => {

    expect(
      getField(
        "ServerHello",
        "SERVER",
        "Selected Cipher Suite"
      )
    ).toBe(
      "TLS_AES_128_GCM_SHA256"
    );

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

  it("uses distinct sender and receiver endpoints", () => {

    expect(
      scenario.messages.every(
        message =>
          message.sender !== message.receiver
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
