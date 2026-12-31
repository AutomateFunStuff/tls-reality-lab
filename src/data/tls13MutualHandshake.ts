
import type {
  HandshakeMessage,
  HandshakeScenario,
} from "../types/handshake";

import {
  tls13Handshake,
} from "./tls13Handshake";


// ==========================================
// Retrieve existing TLS 1.3 messages
// ==========================================

function getBaseMessage(
  name: string,
  sender: "CLIENT" | "SERVER"
): HandshakeMessage {

  const message = tls13Handshake.messages.find(
    item =>
      item.name === name &&
      item.sender === sender
  );

  if (!message) {
    throw new Error(
      `Missing TLS 1.3 message: ${name} (${sender})`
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

  protection: "ENCRYPTED",

  summary:
    "The server requests client certificate authentication.",

  explanation:
    "The server communicates its acceptable client authentication signature algorithms and certificate authority preferences. The client must select an appropriate certificate for this simulated mutual TLS connection.",

  fields: [

    {
      name: "Certificate Request Context",
      value: "Empty",
      explanation:
        "The request context is empty for client authentication during the initial TLS 1.3 handshake.",
    },

    {
      name: "Signature Algorithms",
      value:
        "rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256",
      explanation:
        "The signature schemes accepted by the server for client CertificateVerify authentication.",
    },

    {
      name: "Certificate Authorities",
      value: "TLS Reality Lab Client Issuing CA",
      explanation:
        "An illustrative certificate authority preference advertised by the server. This is not proof of certificate trust.",
    },

    {
      name: "Client Authentication Policy",
      value: "Required",
      explanation:
        "The simulated server policy requires successful client certificate authentication. This is a policy description, not a CertificateRequest wire field.",
    },

  ],

  rfcReference:
    "https://www.rfc-editor.org/rfc/rfc8446#section-4.3.2",

};


// ==========================================
// Client Certificate
// ==========================================

const clientCertificate: HandshakeMessage = {

  id: 0,

  name: "Certificate",

  sender: "CLIENT",

  receiver: "SERVER",

  protection: "ENCRYPTED",

  summary:
    "The client presents its certificate chain.",

  explanation:
    "The client presents certificate metadata representing its application identity. The server evaluates the certificate against its client authentication policy.",

  fields: [

    {
      name: "Certificate Request Context",
      value: "Empty",
      explanation:
        "The client echoes the context from the initial CertificateRequest message.",
    },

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
        "An illustrative application identity. Authorization of this identity requires a separate application policy.",
    },

    {
      name: "Public Key Algorithm",
      value: "RSA 2048",
      explanation:
        "The client certificate contains an RSA public key.",
    },

    {
      name: "Certificate Signature Algorithm",
      value: "sha256WithRSAEncryption",
      explanation:
        "The signature algorithm used by the issuing certificate authority.",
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
        "The simulated client presents its leaf certificate and issuing intermediate CA.",
    },

    {
      name: "Certificate Validation",
      value: "Successful in this simulation",
      explanation:
        "Successful client certificate validation is assumed. No live certificate verification is performed.",
    },

  ],

  rfcReference:
    "https://www.rfc-editor.org/rfc/rfc8446#section-4.4.2",

};


// ==========================================
// Client CertificateVerify
// ==========================================

const clientCertificateVerify: HandshakeMessage = {

  id: 0,

  name: "CertificateVerify",

  sender: "CLIENT",

  receiver: "SERVER",

  protection: "ENCRYPTED",

  summary:
    "The client proves possession of its certificate's private key.",

  explanation:
    "The server verifies the client's handshake authentication signature using the public key in the client certificate. Successful verification demonstrates possession of the corresponding private key in the protocol.",

  fields: [

    {
      name: "Signature Scheme",
      value: "rsa_pss_rsae_sha256",
      explanation:
        "The client selects an RSA-PSS signature scheme accepted by the server.",
    },

    {
      name: "Signature Context",
      value: "TLS 1.3, client CertificateVerify",
      explanation:
        "The protocol distinguishes client authentication signatures from server authentication signatures.",
    },

    {
      name: "Verification Key",
      value: "Client certificate public key",
      explanation:
        "The server verifies client authentication using the client's certificate public key.",
    },

    {
      name: "Authentication Result",
      value: "Successful in this simulation",
      explanation:
        "Successful client authentication is assumed. No signature is generated or verified by this simulation.",
    },

  ],

  rfcReference:
    "https://www.rfc-editor.org/rfc/rfc8446#section-4.4.3",

};


// ==========================================
// Update client Finished metadata
// ==========================================

const clientFinished = getBaseMessage(
  "Finished",
  "CLIENT"
);

clientFinished.summary =
  "The client completes the mutual TLS handshake.";

clientFinished.explanation =
  "The client sends its protected Finished message after presenting its certificate and authentication signature. The simulated connection completes with successful authentication of both endpoints.";

clientFinished.fields = [

  {
    name: "Message Direction",
    value: "Client to Server",
    explanation:
      "The client sends the final Finished message.",
  },

  {
    name: "Verification Purpose",
    value: "Handshake integrity",
    explanation:
      "The Finished message confirms handshake integrity.",
  },

  {
    name: "Verification Result",
    value: "Successful in this simulation",
    explanation:
      "Successful verification is assumed.",
  },

  {
    name: "Application Encryption",
    value: "AES-128-GCM",
    explanation:
      "The negotiated authenticated encryption algorithm.",
  },

  {
    name: "Client Certificate Authentication",
    value: "Successful in this simulation",
    explanation:
      "The simulated server accepts the client certificate and authentication signature.",
  },

  {
    name: "Handshake Status",
    value: "Complete",
    explanation:
      "The simulated mutual TLS handshake has completed.",
  },

];


// ==========================================
// Assemble the mutual TLS message sequence
// ==========================================

const messages: HandshakeMessage[] = [

  getBaseMessage("ClientHello", "CLIENT"),

  getBaseMessage("ServerHello", "SERVER"),

  getBaseMessage(
    "EncryptedExtensions",
    "SERVER"
  ),

  certificateRequest,

  getBaseMessage("Certificate", "SERVER"),

  getBaseMessage(
    "CertificateVerify",
    "SERVER"
  ),

  getBaseMessage("Finished", "SERVER"),

  clientCertificate,

  clientCertificateVerify,

  clientFinished,

];


// ==========================================
// Export the complete scenario
// ==========================================

export const tls13MutualHandshake:
  HandshakeScenario = {

    id: "tls13-mutual-handshake",

    title: "TLS 1.3 Mutual TLS Handshake",

    version: "TLS 1.3",

    source: "SIMULATED",

    description:
      "A simulated TLS 1.3 mutual authentication handshake using ECDSA server authentication, RSA client authentication, X25519 and AES-128-GCM.",

    messages: messages.map(
      (message, index) => ({
        ...message,
        id: index + 1,
      })
    ),

  };
