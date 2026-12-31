import type {
  FailureScenario,
  FailureStage,
  TLSAlertMetadata,
  EndpointTLSCapabilities,
  CertificateFailureMetadata,
  FailureNegotiationMetadata,
} from "../types/failureIntelligence";

import type {
  Endpoint,
  HandshakeMessage,
} from "../types/handshake";

import {
  findTLSAlertByCode,
} from "./tlsAlerts";

import {
  tls13Handshake,
} from "./tls13Handshake";

import {
  tls13MutualHandshake,
} from "./tls13MutualHandshake";


// ==========================================
// 1. Default Metadata
// ==========================================

function createCapabilities():
  EndpointTLSCapabilities {

  return {
    supportedVersions: ["TLS 1.3"],

    cipherSuites: [
      "TLS_AES_128_GCM_SHA256",
    ],

    supportedGroups: [
      "X25519",
    ],

    signatureAlgorithms: [
      "ecdsa_secp256r1_sha256",
      "rsa_pss_rsae_sha256",
    ],

    applicationProtocols: [
      "h2",
    ],
  };

}


function createUnknownCertificate():
  CertificateFailureMetadata {

  return {
    presence: "UNKNOWN",
    validity: "UNKNOWN",
    trust: "UNKNOWN",
    identity: "UNKNOWN",
    publicKeyAlgorithm: null,
  };

}


function createNegotiation():
  FailureNegotiationMetadata {

  return {
    selectedVersion: null,
    selectedCipherSuite: null,
    selectedGroup: null,
    serverSignatureScheme: null,
    clientSignatureScheme: null,
    selectedApplicationProtocol: null,
    clientKeyShareGroups: ["X25519"],
    serverKeyShareGroup: null,
    helloRetryCount: 0,
  };

}


// ==========================================
// 2. Alert Factory
// ==========================================

function createAlert(
  code: number,
  sender: Endpoint,
  visibility: TLSAlertMetadata["visibility"]
): TLSAlertMetadata {

  const definition = findTLSAlertByCode(code);

  if (!definition) {
    throw new Error(
      `Unknown TLS alert code: ${code}`
    );
  }

  return {
    description: definition.name,
    code,
    level: "FATAL",
    sender,
    receiver:
      sender === "CLIENT"
        ? "SERVER"
        : "CLIENT",
    visibility,
  };

}


// ==========================================
// 3. Timeline Helpers
// ==========================================

function getMessagesThrough(
  messages: HandshakeMessage[],
  name: string,
  sender: Endpoint
): HandshakeMessage[] {

  const index = messages.findIndex(
    message =>
      message.name === name &&
      message.sender === sender
  );

  if (index === -1) {
    throw new Error(
      `Missing handshake message: ${name}`
    );
  }

  return structuredClone(
    messages.slice(0, index + 1)
  );

}


function updateField(
  messages: HandshakeMessage[],
  messageName: string,
  sender: Endpoint,
  fieldName: string,
  value: string
): void {

  const field = messages.find(
    message =>
      message.name === messageName &&
      message.sender === sender
  )?.fields.find(
    item => item.name === fieldName
  );

  if (!field) {
    throw new Error(
      `Missing handshake field: ${fieldName}`
    );
  }

  field.value = value;

  field.explanation =
    "Reported metadata for this simulated failure.";

}


function appendAlert(
  scenario: FailureScenario
): FailureScenario {

  if (!scenario.alert) {
    return scenario;
  }

  const alert = scenario.alert;

  if (
    !alert.sender ||
    !alert.receiver ||
    alert.visibility === "UNKNOWN"
  ) {
    return scenario;
  }

  scenario.messages.push({

    id: scenario.messages.length + 1,

    name: "Alert",

    sender: alert.sender,

    receiver: alert.receiver,

    protection: alert.visibility,

    summary: `TLS alert: ${alert.description}`,

    explanation:
      "The modeled endpoint reports a fatal TLS alert.",

    fields: [
      {
        name: "Alert Description",
        value: alert.description,
        explanation:
          "Reported TLS alert identifier.",
      },
      {
        name: "Alert Code",
        value: String(alert.code),
        explanation:
          "Numeric TLS alert description code.",
      },
      {
        name: "Alert Level",
        value: alert.level,
        explanation:
          "Reported severity of the TLS alert.",
      },
    ],

    rfcReference: "RFC 8446 Section 6",

  });

  scenario.messages = scenario.messages.map(
    (message, index) => ({
      ...message,
      id: index + 1,
    })
  );

  return scenario;

}


// ==========================================
// 4. Base Scenario Factory
// ==========================================

function createScenario(
  id: string,
  title: string,
  description: string,
  stage: FailureStage,
  alertCode: number,
  sender: Endpoint,
  visibility: TLSAlertMetadata["visibility"]
): FailureScenario {

  const messages = getMessagesThrough(
    tls13Handshake.messages,
    "ClientHello",
    "CLIENT"
  );

  updateField(
    messages,
    "ClientHello",
    "CLIENT",
    "Supported Versions",
    "TLS 1.3"
  );

  updateField(
    messages,
    "ClientHello",
    "CLIENT",
    "Cipher Suites",
    "TLS_AES_128_GCM_SHA256"
  );

  updateField(
    messages,
    "ClientHello",
    "CLIENT",
    "Supported Groups",
    "X25519"
  );

  updateField(
    messages,
    "ClientHello",
    "CLIENT",
    "ALPN",
    "h2"
  );

  return {
    id,
    title,
    description,
    source: "SIMULATED",
    attemptedVersion: "TLS 1.3",
    clientCapabilities: createCapabilities(),
    serverCapabilities: createCapabilities(),
    negotiation: createNegotiation(),
    serverCertificate: createUnknownCertificate(),
    clientCertificate: createUnknownCertificate(),
    clientAuthenticationPolicy: "NOT_REQUESTED",
    messages,
    alert: createAlert(
      alertCode,
      sender,
      visibility
    ),
    reportedFailureStage: stage,
  };

}


// ==========================================
// 5. Negotiated TLS 1.3 Context
// ==========================================

function applyNegotiatedContext(
  scenario: FailureScenario
): void {

  scenario.negotiation = {
    ...scenario.negotiation,
    selectedVersion: "TLS 1.3",
    selectedCipherSuite:
      "TLS_AES_128_GCM_SHA256",
    selectedGroup: "X25519",
    serverKeyShareGroup: "X25519",
  };

}


function applyServerCertificateContext(
  scenario: FailureScenario
): void {

  scenario.serverCertificate = {
    presence: "PRESENT",
    validity: "VALID",
    trust: "TRUSTED",
    identity: "MATCHED",
    publicKeyAlgorithm: "Elliptic Curve P-256",
  };

}


function applyServerAuthenticationContext(
  scenario: FailureScenario
): void {

  applyNegotiatedContext(scenario);

  applyServerCertificateContext(scenario);

  scenario.negotiation.serverSignatureScheme =
    "ecdsa_secp256r1_sha256";

  scenario.negotiation.selectedApplicationProtocol =
    "h2";

}


// ==========================================
// 6. F01 - Protocol Version Mismatch
// ==========================================

function protocolMismatch(): FailureScenario {

  const scenario = createScenario(
    "failure-protocol-version",
    "TLS Version Mismatch",
    "The client offers TLS 1.3 while the server permits only TLS 1.2.",
    "CLIENT_HELLO",
    70,
    "SERVER",
    "PLAINTEXT"
  );

  scenario.serverCapabilities.supportedVersions =
    ["TLS 1.2"];

  scenario.serverCapabilities.cipherSuites = [
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
  ];

  return appendAlert(scenario);

}


// ==========================================
// 7. F02 - Cipher Suite Mismatch
// ==========================================

function cipherMismatch(): FailureScenario {

  const scenario = createScenario(
    "failure-cipher-suite",
    "No Common Cipher Suite",
    "The endpoints have no common TLS 1.3 cipher suite.",
    "CLIENT_HELLO",
    40,
    "SERVER",
    "PLAINTEXT"
  );

  scenario.serverCapabilities.cipherSuites = [
    "TLS_AES_256_GCM_SHA384",
  ];

  return appendAlert(scenario);

}


// ==========================================
// 8. F03 - Key Exchange Group Mismatch
// ==========================================

function groupMismatch(): FailureScenario {

  const scenario = createScenario(
    "failure-key-exchange-group",
    "No Common Key Exchange Group",
    "The endpoints have no common supported key exchange group.",
    "CLIENT_HELLO",
    40,
    "SERVER",
    "PLAINTEXT"
  );

  scenario.serverCapabilities.supportedGroups = [
    "secp384r1",
  ];

  return appendAlert(scenario);

}


// ==========================================
// 9. F04 - Inconsistent Key Share
// ==========================================

function invalidKeyShare(): FailureScenario {

  const scenario = createScenario(
    "failure-key-share",
    "Inconsistent Server Key Share",
    "The server selects a group not represented in the client's initial key share, without a retry.",
    "SERVER_HELLO",
    47,
    "CLIENT",
    "PLAINTEXT"
  );

  scenario.clientCapabilities.supportedGroups = [
    "X25519",
    "secp256r1",
  ];

  scenario.serverCapabilities.supportedGroups = [
    "X25519",
    "secp256r1",
  ];

  scenario.messages = getMessagesThrough(
    tls13Handshake.messages,
    "ServerHello",
    "SERVER"
  );

  applyNegotiatedContext(scenario);

  scenario.negotiation.selectedGroup =
    "secp256r1";

  scenario.negotiation.serverKeyShareGroup =
    "secp256r1";

  updateField(
    scenario.messages,
    "ServerHello",
    "SERVER",
    "Selected Key Exchange Group",
    "secp256r1"
  );

  updateField(
    scenario.messages,
    "ServerHello",
    "SERVER",
    "Server Key Share",
    "secp256r1 public key share"
  );

  return appendAlert(scenario);

}


// ==========================================
// 10. F05 - Signature Algorithm Mismatch
// ==========================================

function signatureMismatch(): FailureScenario {

  const scenario = createScenario(
    "failure-signature-algorithm",
    "No Common Signature Algorithm",
    "The client and server have incompatible handshake signature capabilities.",
    "CLIENT_HELLO",
    40,
    "SERVER",
    "PLAINTEXT"
  );

  scenario.clientCapabilities.signatureAlgorithms = [
    "ecdsa_secp256r1_sha256",
  ];

  scenario.serverCapabilities.signatureAlgorithms = [
    "rsa_pss_rsae_sha256",
  ];

  updateField(
    scenario.messages,
    "ClientHello",
    "CLIENT",
    "Signature Algorithms",
    "ecdsa_secp256r1_sha256"
  );

  return appendAlert(scenario);

}


// ==========================================
// 11. F06/F07/F11 - Certificate Failures
// ==========================================

function createServerCertificateFailure(
  id: string,
  title: string,
  description: string,
  code: number,
  changes: Partial<CertificateFailureMetadata>
): FailureScenario {

  const scenario = createScenario(
    id,
    title,
    description,
    "SERVER_AUTHENTICATION",
    code,
    "CLIENT",
    "ENCRYPTED"
  );

  scenario.messages = getMessagesThrough(
    tls13Handshake.messages,
    "Certificate",
    "SERVER"
  );

  applyNegotiatedContext(scenario);

  scenario.negotiation.selectedApplicationProtocol =
    "h2";

  applyServerCertificateContext(scenario);

  scenario.serverCertificate = {
    ...scenario.serverCertificate,
    ...changes,
  };

  updateField(
    scenario.messages,
    "Certificate",
    "SERVER",
    "Certificate Validation",
    "Failed in this simulation"
  );

  return appendAlert(scenario);

}


// ==========================================
// 12. F08/F09 - Client Authentication
// ==========================================

function createClientCertificateFailure(
  missing: boolean
): FailureScenario {

  const scenario = createScenario(

    missing
      ? "failure-missing-client-certificate"
      : "failure-untrusted-client-certificate",

    missing
      ? "Missing Required Client Certificate"
      : "Untrusted Client Certificate",

    missing
      ? "The server requires client authentication, but the client supplies an empty certificate list."
      : "The server cannot establish trust in the supplied client certificate.",

    "CLIENT_AUTHENTICATION",

    missing ? 116 : 48,

    "SERVER",

    "ENCRYPTED"

  );

  scenario.clientAuthenticationPolicy =
    "REQUIRED";

  applyServerAuthenticationContext(scenario);

  scenario.messages = getMessagesThrough(
    tls13MutualHandshake.messages,
    "Certificate",
    "CLIENT"
  );

  scenario.clientCertificate = {

    presence: missing
      ? "ABSENT"
      : "PRESENT",

    validity: missing
      ? "UNKNOWN"
      : "VALID",

    trust: missing
      ? "UNKNOWN"
      : "UNTRUSTED",

    identity: "NOT_APPLICABLE",

    publicKeyAlgorithm: missing
      ? null
      : "RSA 2048",

  };

  const certificate = scenario.messages.find(
    message =>
      message.name === "Certificate" &&
      message.sender === "CLIENT"
  );

  if (!certificate) {
    throw new Error(
      "Missing client Certificate message"
    );
  }

  if (missing) {

    certificate.summary =
      "Client supplies an empty certificate list.";

    certificate.explanation =
      "No suitable client certificate was supplied.";

    certificate.fields = [
      {
        name: "Certificate Request Context",
        value: "Empty",
        explanation:
          "Initial handshake authentication context.",
      },
      {
        name: "Certificate List",
        value: "Empty",
        explanation:
          "No client certificate was supplied.",
      },
    ];

  } else {

    updateField(
      scenario.messages,
      "Certificate",
      "CLIENT",
      "Certificate Validation",
      "Failed: untrusted certificate"
    );

  }

  return appendAlert(scenario);

}


// ==========================================
// 13. F10 - ALPN Mismatch
// ==========================================

function alpnMismatch(): FailureScenario {

  const scenario = createScenario(
    "failure-alpn",
    "No Common Application Protocol",
    "The client offers HTTP/2 while the server permits only HTTP/1.1.",
    "APPLICATION_PROTOCOL_NEGOTIATION",
    120,
    "SERVER",
    "PLAINTEXT"
  );

  scenario.serverCapabilities.applicationProtocols =
    ["http/1.1"];

  return appendAlert(scenario);

}


// ==========================================
// 14. F12 - Unexpected Message
// ==========================================

function unexpectedMessage(): FailureScenario {

  const scenario = createScenario(
    "failure-unexpected-message",
    "Unexpected Handshake Message",
    "A TLS 1.2 ServerHelloDone message appears during a modeled TLS 1.3 handshake.",
    "SERVER_HELLO",
    10,
    "CLIENT",
    "PLAINTEXT"
  );

  scenario.messages.push({

    id: 2,

    name: "ServerHelloDone",

    sender: "SERVER",

    receiver: "CLIENT",

    protection: "PLAINTEXT",

    summary:
      "Unexpected ServerHelloDone message.",

    explanation:
      "ServerHelloDone is not part of a TLS 1.3 handshake.",

    fields: [
      {
        name: "Message Body",
        value: "Empty",
        explanation:
          "Modeled unexpected handshake message.",
      },
    ],

    rfcReference: "RFC 8446 Section 4",

  });

  return appendAlert(scenario);

}


// ==========================================
// 15. Scenario Registry
// ==========================================

const registeredScenarios: FailureScenario[] = [

  protocolMismatch(),

  cipherMismatch(),

  groupMismatch(),

  invalidKeyShare(),

  signatureMismatch(),

  createServerCertificateFailure(
    "failure-expired-server-certificate",
    "Expired Server Certificate",
    "The client rejects an expired server certificate.",
    45,
    {
      validity: "EXPIRED",
    }
  ),

  createServerCertificateFailure(
    "failure-untrusted-server-certificate",
    "Untrusted Server Certificate",
    "The client cannot establish trust in the server certificate chain.",
    48,
    {
      trust: "UNTRUSTED",
    }
  ),

  createClientCertificateFailure(true),

  createClientCertificateFailure(false),

  alpnMismatch(),

  createServerCertificateFailure(
    "failure-hostname-mismatch",
    "Certificate Hostname Mismatch",
    "The server certificate identity does not match the expected hostname.",
    42,
    {
      identity: "MISMATCH",
    }
  ),

  unexpectedMessage(),

];


// ==========================================
// 16. Registry Access
// ==========================================

export const DEFAULT_FAILURE_SCENARIO_ID =
  "failure-cipher-suite";


export function getFailureScenarios():
  FailureScenario[] {

  return structuredClone(
    registeredScenarios
  );

}


export function getFailureScenario(
  id: string
): FailureScenario | undefined {

  const scenario = registeredScenarios.find(
    item => item.id === id
  );

  return scenario
    ? structuredClone(scenario)
    : undefined;

}


export function getDefaultFailureScenario():
  FailureScenario {

  const scenario = getFailureScenario(
    DEFAULT_FAILURE_SCENARIO_ID
  );

  if (!scenario) {

    throw new Error(
      "Default failure scenario is missing."
    );

  }

  return scenario;

}
