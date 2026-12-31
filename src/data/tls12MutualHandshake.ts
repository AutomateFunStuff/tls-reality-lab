
import type {
  Endpoint,
  HandshakeMessage,
  HandshakeScenario,
} from "../types/handshake";

import {
  tls12Handshake,
} from "./tls12Handshake";


// ==========================================
// Clone existing TLS 1.2 messages
// ==========================================

function getBaseMessage(
  name: string,
  sender: Endpoint
): HandshakeMessage {

  const message = tls12Handshake.messages.find(
    item =>
      item.name === name &&
      item.sender === sender
  );

  if (!message) {
    throw new Error(
      `Missing TLS 1.2 message: ${name} (${sender})`
    );
  }

  return structuredClone(message);

}


// ==========================================
// Server CertificateRequest
// ==========================================

const certificateRequest: HandshakeMessage = {

  id: 0,

  name: "CertificateRequest",

  sender: "SERVER",

  receiver: "CLIENT",

  protection: "PLAINTEXT",

  summary:
    "The server requests client certificate authentication.",

  explanation:
    "The server advertises acceptable client certificate types, signature algorithms and certificate authority preferences.",

  fields: [

    {
      name: "Certificate Types",
      value: "rsa_sign, ecdsa_sign",
      explanation:
        "The server accepts RSA and ECDSA signing certificates for client authentication.",
    },

    {
      name: "Signature Algorithms",
      value:
        "rsa_pkcs1_sha256, ecdsa_secp256r1_sha256",
      explanation:
        "Normalized names for the signature algorithm capabilities accepted by the server in this TLS 1.2 simulation.",
    },

    {
      name: "Certificate Authorities",
      value: "TLS Reality Lab Client Issuing CA",
      explanation:
        "An illustrative acceptable certificate authority name. This does not establish certificate trust.",
    },

    {
      name: "Client Authentication Policy",
      value: "Required",
      explanation:
        "The simulated server requires successful client authentication. This represents server policy rather than a wire-level field.",
    },

  ],

  rfcReference:
    "https://www.rfc-editor.org/rfc/rfc5246#section-7.4.4",

};


// ==========================================
// Update ServerHelloDone
// ==========================================

const serverHelloDone = getBaseMessage(
  "ServerHelloDone",
  "SERVER"
);

serverHelloDone.explanation =
  "The server completes its initial handshake messages. The client must now respond with its certificate and key exchange parameters.";

serverHelloDone.fields = [

  {
    name: "Message Body",
    value: "Empty",
    explanation:
      "ServerHelloDone contains no handshake message body.",
  },

  {
    name: "Client Certificate Authentication",
    value: "Requested",
    explanation:
      "The server has requested client certificate authentication.",
  },

];


// ==========================================
// Client Certificate
// ==========================================

const clientCertificate: HandshakeMessage = {

  id: 0,

  name: "Certificate",

  sender: "CLIENT",

  receiver: "SERVER",

  protection: "PLAINTEXT",

  summary:
    "The client presents its certificate chain.",

  explanation:
    "The client presents certificate metadata representing its application identity. During this initial TLS 1.2 handshake, the client certificate message is transmitted without encryption.",

  fields: [

    {
      name: "Certificate Subject",
      value: "application-client",
      explanation:
        "The application identity represented by the client certificate.",
    },

    {
      name: "Subject Alternative Name",
      value:
        "URI:spiffe://example.com/application-client",
      explanation:
        "An illustrative application identity. Authorization requires a separate application policy.",
    },

    {
      name: "Public Key Algorithm",
      value: "Elliptic Curve P-256",
      explanation:
        "The client certificate contains an elliptic curve public key used for ECDSA authentication.",
    },

    {
      name: "Certificate Signature Algorithm",
      value: "sha256WithRSAEncryption",
      explanation:
        "The issuing certificate authority uses an RSA signature. The CA signature algorithm does not need to match the client public key algorithm.",
    },

    {
      name: "Key Usage",
      value: "digitalSignature",
      explanation:
        "The certificate permits digital signature operations.",
    },

    {
      name: "Extended Key Usage",
      value: "clientAuth",
      explanation:
        "The certificate explicitly permits TLS client authentication.",
    },

    {
      name: "Certificate Chain",
      value: "Leaf and intermediate certificates",
      explanation:
        "The client presents its leaf certificate and issuing intermediate CA.",
    },

    {
      name: "Certificate Validation",
      value: "Successful in this simulation",
      explanation:
        "Successful client certificate validation is assumed. No live verification is performed.",
    },

  ],

  rfcReference:
    "https://www.rfc-editor.org/rfc/rfc5246#section-7.4.6",

};


// ==========================================
// Client CertificateVerify
// ==========================================

const clientCertificateVerify: HandshakeMessage = {

  id: 0,

  name: "CertificateVerify",

  sender: "CLIENT",

  receiver: "SERVER",

  protection: "PLAINTEXT",

  summary:
    "The client proves possession of its certificate's private key.",

  explanation:
    "The client authenticates the preceding handshake messages with its certificate signature. The server verifies this signature using the client's certificate public key.",

  fields: [

    {
      name: "Signature Scheme",
      value: "ecdsa_secp256r1_sha256",
      explanation:
        "A normalized label representing ECDSA with SHA-256 and a P-256 client certificate in this TLS 1.2 simulation.",
    },

    {
      name: "Signature Context",
      value: "TLS 1.2 client handshake authentication",
      explanation:
        "TLS 1.2 CertificateVerify authenticates the preceding handshake messages. It does not use the TLS 1.3 CertificateVerify context string.",
    },

    {
      name: "Verification Key",
      value: "Client certificate public key",
      explanation:
        "The server uses the public key from the client certificate to verify client authentication.",
    },

    {
      name: "Authentication Result",
      value: "Successful in this simulation",
      explanation:
        "Successful verification is assumed. No signature is generated or verified by this simulation.",
    },

  ],

  rfcReference:
    "https://www.rfc-editor.org/rfc/rfc5246#section-7.4.8",

};


// ==========================================
// Update final server Finished
// ==========================================

const serverFinished = getBaseMessage(
  "Finished",
  "SERVER"
);

serverFinished.summary =
  "The server completes the mutual TLS handshake.";

serverFinished.explanation =
  "The server sends its protected Finished message after successful client authentication and handshake verification in this simulation.";

serverFinished.fields = [

  ...serverFinished.fields,

  {
    name: "Client Certificate Authentication",
    value: "Successful in this simulation",
    explanation:
      "The simulated server accepts the client certificate and authentication signature.",
  },

  {
    name: "Server Certificate Authentication",
    value: "Successful in this simulation",
    explanation:
      "The simulated client accepts the server certificate and authenticated key exchange parameters.",
  },

];


// ==========================================
// Assemble the complete handshake
// ==========================================

const messages: HandshakeMessage[] = [

  getBaseMessage("ClientHello", "CLIENT"),

  getBaseMessage("ServerHello", "SERVER"),

  getBaseMessage("Certificate", "SERVER"),

  getBaseMessage("ServerKeyExchange", "SERVER"),

  certificateRequest,

  serverHelloDone,

  clientCertificate,

  getBaseMessage("ClientKeyExchange", "CLIENT"),

  clientCertificateVerify,

  getBaseMessage("ChangeCipherSpec", "CLIENT"),

  getBaseMessage("Finished", "CLIENT"),

  getBaseMessage("ChangeCipherSpec", "SERVER"),

  serverFinished,

];


// ==========================================
// Export the scenario
// ==========================================

export const tls12MutualHandshake:
  HandshakeScenario = {

    id: "tls12-mutual-handshake",

    title: "TLS 1.2 Mutual TLS Handshake",

    version: "TLS 1.2",

    source: "SIMULATED",

    description:
      "A simulated TLS 1.2 mutual authentication handshake using ECDHE, RSA server authentication, ECDSA client authentication and AES-128-GCM.",

    messages: messages.map(
      (message, index) => ({
        ...message,
        id: index + 1,
      })
    ),

  };
