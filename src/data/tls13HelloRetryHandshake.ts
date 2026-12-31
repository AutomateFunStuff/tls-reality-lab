
import type {
  Endpoint,
  HandshakeMessage,
  HandshakeScenario,
} from "../types/handshake";

import {
  tls13Handshake,
} from "./tls13Handshake";


// ==========================================
// Clone existing TLS 1.3 messages
// ==========================================

function getBaseMessage(
  name: string,
  sender: Endpoint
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
// Update descriptive metadata
// ==========================================

function updateField(
  message: HandshakeMessage,
  name: string,
  value: string,
  explanation: string
): void {

  const field = message.fields.find(
    item => item.name === name
  );

  if (!field) {
    throw new Error(
      `Missing field: ${name} in ${message.name}`
    );
  }

  field.value = value;
  field.explanation = explanation;

}


// ==========================================
// 1. Initial ClientHello
// ==========================================

const initialClientHello = getBaseMessage(
  "ClientHello",
  "CLIENT"
);

initialClientHello.summary =
  "The client advertises supported groups and an initial X25519 key share.";

initialClientHello.explanation =
  "The client supports both X25519 and secp256r1 but initially supplies only an X25519 public key share. The simulated server requires secp256r1.";

updateField(
  initialClientHello,
  "Supported Groups",
  "X25519, secp256r1",
  "The client supports both elliptic curve groups."
);

updateField(
  initialClientHello,
  "Key Share",
  "X25519 public key share",
  "Only X25519 is represented in the initial key share extension."
);

initialClientHello.fields.push({

  name: "ClientHello Attempt",

  value: "1",

  explanation:
    "The first ClientHello in this simulated handshake.",

});


// ==========================================
// 2. HelloRetryRequest
// ==========================================

const helloRetryRequest: HandshakeMessage = {

  id: 0,

  name: "HelloRetryRequest",

  sender: "SERVER",

  receiver: "CLIENT",

  protection: "PLAINTEXT",

  summary:
    "The server requests a secp256r1 key share.",

  explanation:
    "The server selects a supported group for which the client did not provide an initial key share. It requests a second ClientHello containing the required public key share.",

  fields: [

    {
      name: "Message Encoding",
      value: "ServerHello",
      explanation:
        "HelloRetryRequest uses the ServerHello message structure with a protocol-defined distinguishing random value.",
    },

    {
      name: "Legacy Version",
      value: "0x0303",
      explanation:
        "The legacy version field retains the TLS 1.2 identifier for compatibility.",
    },

    {
      name: "Selected Version",
      value: "TLS 1.3",
      explanation:
        "The server selects TLS 1.3 through the supported_versions extension.",
    },

    {
      name: "Selected Cipher Suite",
      value: "TLS_AES_128_GCM_SHA256",
      explanation:
        "The selected cipher suite must remain consistent in the final ServerHello.",
    },

    {
      name: "Requested Key Exchange Group",
      value: "secp256r1",
      explanation:
        "The requested group was advertised by the client but was not supplied in the initial key share.",
    },

    {
      name: "Retry Reason",
      value: "Required key share not supplied",
      explanation:
        "The server requires a public key share for a different supported group.",
    },

    {
      name: "Additional Round Trips",
      value: "1",
      explanation:
        "The retry adds one network round trip to this full handshake.",
    },

  ],

  rfcReference:
    "https://www.rfc-editor.org/rfc/rfc8446#section-4.1.4",

};


// ==========================================
// 3. Second ClientHello
// ==========================================

const retryClientHello =
  structuredClone(initialClientHello);

retryClientHello.summary =
  "The client supplies the requested secp256r1 key share.";

retryClientHello.explanation =
  "The client responds to HelloRetryRequest with a second ClientHello. The original supported groups, cipher suites and other unchanged capabilities are preserved.";

updateField(
  retryClientHello,
  "Key Share",
  "secp256r1 public key share",
  "The second ClientHello supplies the public key share requested by the server."
);

updateField(
  retryClientHello,
  "ClientHello Attempt",
  "2",
  "The second ClientHello follows HelloRetryRequest."
);


// ==========================================
// 4. Final ServerHello
// ==========================================

const finalServerHello = getBaseMessage(
  "ServerHello",
  "SERVER"
);

finalServerHello.summary =
  "The server accepts the retried ClientHello.";

finalServerHello.explanation =
  "The server selects secp256r1 after receiving the requested public key share. The selected protocol and cipher suite remain consistent with HelloRetryRequest.";

updateField(
  finalServerHello,
  "Selected Key Exchange Group",
  "secp256r1",
  "The final selected group matches the group requested in HelloRetryRequest."
);

updateField(
  finalServerHello,
  "Server Key Share",
  "secp256r1 public key share",
  "A descriptive representation of the server's public key share."
);


// ==========================================
// 5. Final client Finished
// ==========================================

const clientFinished = getBaseMessage(
  "Finished",
  "CLIENT"
);

clientFinished.summary =
  "The client completes the handshake after one retry.";

clientFinished.fields.push({

  name: "HelloRetryRequest Count",

  value: "1",

  explanation:
    "The handshake completed after a single HelloRetryRequest.",

});


// ==========================================
// Assemble the handshake
// ==========================================

const messages: HandshakeMessage[] = [

  initialClientHello,

  helloRetryRequest,

  retryClientHello,

  finalServerHello,

  getBaseMessage(
    "EncryptedExtensions",
    "SERVER"
  ),

  getBaseMessage(
    "Certificate",
    "SERVER"
  ),

  getBaseMessage(
    "CertificateVerify",
    "SERVER"
  ),

  getBaseMessage(
    "Finished",
    "SERVER"
  ),

  clientFinished,

];


// ==========================================
// Export scenario
// ==========================================

export const tls13HelloRetryHandshake:
  HandshakeScenario = {

    id: "tls13-hello-retry-handshake",

    title: "TLS 1.3 HelloRetryRequest",

    version: "TLS 1.3",

    source: "SIMULATED",

    description:
      "A simulated TLS 1.3 full handshake in which the server requests a secp256r1 public key share after the client initially supplies X25519.",

    messages: messages.map(
      (message, index) => ({
        ...message,
        id: index + 1,
      })
    ),

  };
