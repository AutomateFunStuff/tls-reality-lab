import type {
  HandshakeScenario,
  HandshakeMessage,
  Endpoint,
} from "../types/handshake";

import type {
  AssessmentStatus,
  SecurityFinding,
  AlgorithmCategory,
} from "../types/securityAssessment";

import {
  references,
} from "../data/cryptographicAlgorithms";


function field(
  message: HandshakeMessage | undefined,
  name: string
): string | null {

  return message?.fields.find(
    item => item.name === name
  )?.value?.trim() || null;

}


function messages(
  scenario: HandshakeScenario,
  name: string,
  sender: Endpoint
): HandshakeMessage[] {

  return scenario.messages.filter(
    message =>
      message.name === name &&
      message.sender === sender
  );

}


function parseGroups(
  value: string | null
): string[] {

  if (!value) {
    return [];
  }

  return value
    .split(",")
    .map(item =>
      item
        .trim()
        .replace(/\s+public key share$/i, "")
        .trim()
    )
    .filter(Boolean);

}


function compareValues(
  expected: string | null,
  actual: string | null
): AssessmentStatus {

  if (!expected || !actual) {
    return "UNKNOWN";
  }

  return expected === actual
    ? "PASS"
    : "FAIL";

}


function createFinding(
  scenario: HandshakeScenario,
  id: string,
  title: string,
  category: AlgorithmCategory,
  status: AssessmentStatus,
  observedValue: string | null,
  description: string
): SecurityFinding {

  return {

    id,

    title,

    category,

    status,

    severity:
      status === "FAIL" ? "HIGH" : "INFO",

    observedValue,

    description,

    recommendation:
      status === "PASS"
        ? "Retain consistent handshake metadata."
        : "Verify protocol message ordering and reported negotiation metadata.",

    references: [
      scenario.version === "TLS 1.3"
        ? references.tls13
        : references.tls12,
    ],

  };

}


// ==========================================
// 1. Protocol Version Consistency
// ==========================================

export function assessProtocolConsistency(
  scenario: HandshakeScenario
): SecurityFinding {

  const serverHello = messages(
    scenario,
    "ServerHello",
    "SERVER"
  )[0];

  const selectedVersion = field(
    serverHello,
    "Selected Version"
  );

  const status = compareValues(
    scenario.version,
    selectedVersion
  );

  return createFinding(
    scenario,
    "protocol-version-consistency",
    "Protocol Version Consistency",
    "PROTOCOL",
    status,
    selectedVersion,
    status === "PASS"
      ? "The scenario version matches the reported ServerHello version."
      : status === "FAIL"
        ? "The reported ServerHello version conflicts with the scenario version."
        : "Selected protocol metadata is unavailable."
  );

}


// ==========================================
// 2. HelloRetryRequest Message Ordering
// ==========================================

export function assessRetryConsistency(
  scenario: HandshakeScenario
): SecurityFinding {

  const retries = messages(
    scenario,
    "HelloRetryRequest",
    "SERVER"
  );

  const clientHellos = messages(
    scenario,
    "ClientHello",
    "CLIENT"
  );

  const serverHellos = messages(
    scenario,
    "ServerHello",
    "SERVER"
  );

  let status: AssessmentStatus = "UNKNOWN";

  let description =
    "Handshake message metadata is incomplete.";

  if (retries.length > 1) {

    status = "FAIL";

    description =
      "More than one HelloRetryRequest was recorded.";

  } else if (retries.length === 0) {

    if (
      clientHellos.length > 1 ||
      serverHellos.length > 1
    ) {

      status = "FAIL";

      description =
        "Unexpected duplicate hello messages were recorded.";

    } else if (
      clientHellos.length === 1 &&
      serverHellos.length === 1
    ) {

      const clientIndex =
        scenario.messages.indexOf(clientHellos[0]);

      const serverIndex =
        scenario.messages.indexOf(serverHellos[0]);

      status =
        clientIndex < serverIndex
          ? "PASS"
          : "FAIL";

      description =
        status === "PASS"
          ? "ClientHello precedes ServerHello without a retry."
          : "ServerHello appears before ClientHello.";

    }

  } else if (scenario.version !== "TLS 1.3") {

    status = "FAIL";

    description =
      "HelloRetryRequest is not supported in TLS 1.2.";

  } else if (
    clientHellos.length > 2 ||
    serverHellos.length > 1
  ) {

    status = "FAIL";

    description =
      "Unexpected duplicate hello messages were recorded.";

  } else if (
    clientHellos.length === 2 &&
    serverHellos.length === 1
  ) {

    const first =
      scenario.messages.indexOf(clientHellos[0]);

    const retry =
      scenario.messages.indexOf(retries[0]);

    const second =
      scenario.messages.indexOf(clientHellos[1]);

    const final =
      scenario.messages.indexOf(serverHellos[0]);

    status =
      first < retry &&
      retry < second &&
      second < final
        ? "PASS"
        : "FAIL";

    description =
      status === "PASS"
        ? "The modeled HelloRetryRequest sequence is correctly ordered."
        : "The HelloRetryRequest sequence is incorrectly ordered.";

  }

  return createFinding(
    scenario,
    "hello-message-consistency",
    "Hello Message Sequence Consistency",
    "PROTOCOL",
    status,
    `${retries.length} retry request(s)`,
    description
  );

}


// ==========================================
// 3. TLS 1.3 Client Key Share Consistency
// ==========================================

export function assessTLS13ClientKeyShare(
  scenario: HandshakeScenario
): SecurityFinding {

  const clientHellos = messages(
    scenario,
    "ClientHello",
    "CLIENT"
  );

  const serverHello = messages(
    scenario,
    "ServerHello",
    "SERVER"
  )[0];

  const retries = messages(
    scenario,
    "HelloRetryRequest",
    "SERVER"
  );

  const effectiveClientHello =
    retries.length === 1
      ? clientHellos[1]
      : clientHellos[0];

  const selectedGroup = field(
    serverHello,
    "Selected Key Exchange Group"
  );

  const offeredGroups = parseGroups(
    field(effectiveClientHello, "Key Share")
  );

  const sequence =
    assessRetryConsistency(scenario);

  let status: AssessmentStatus = "UNKNOWN";

  if (sequence.status === "FAIL") {

    status = "FAIL";

  } else if (
    sequence.status === "PASS" &&
    selectedGroup &&
    offeredGroups.length > 0
  ) {

    status = offeredGroups.includes(selectedGroup)
      ? "PASS"
      : "FAIL";

  }

  return createFinding(
    scenario,
    "tls13-client-key-share-consistency",
    "TLS 1.3 Client Key Share Consistency",
    "KEY_EXCHANGE",
    status,
    selectedGroup,
    status === "PASS"
      ? "The selected group appears in the effective ClientHello key share metadata."
      : status === "FAIL"
        ? "The selected group or hello sequence conflicts with the reported client key share metadata."
        : "Insufficient metadata to establish client key share consistency."
  );

}


// ==========================================
// 4. TLS 1.2 Client Key Exchange Consistency
// ==========================================

export function assessTLS12ClientKeyExchange(
  scenario: HandshakeScenario
): SecurityFinding {

  const serverExchange = messages(
    scenario,
    "ServerKeyExchange",
    "SERVER"
  )[0];

  const clientExchange = messages(
    scenario,
    "ClientKeyExchange",
    "CLIENT"
  )[0];

  const serverGroup = field(
    serverExchange,
    "Selected Key Exchange Group"
  );

  const clientGroup = field(
    clientExchange,
    "Selected Key Exchange Group"
  );

  const status = compareValues(
    serverGroup,
    clientGroup
  );

  return createFinding(
    scenario,
    "tls12-client-key-exchange-consistency",
    "TLS 1.2 Client Key Exchange Consistency",
    "KEY_EXCHANGE",
    status,
    clientGroup,
    status === "PASS"
      ? "The reported client and server key exchange groups agree."
      : status === "FAIL"
        ? "The client and server key exchange groups conflict."
        : "Required key exchange group metadata is unavailable."
  );

}


// ==========================================
// 5. Server Key Share Consistency
// ==========================================

export function assessServerKeyShare(
  scenario: HandshakeScenario
): SecurityFinding {

  const isTLS13 =
    scenario.version === "TLS 1.3";

  const serverMessage = messages(
    scenario,
    isTLS13
      ? "ServerHello"
      : "ServerKeyExchange",
    "SERVER"
  )[0];

  const selectedGroup = field(
    serverMessage,
    "Selected Key Exchange Group"
  );

  const shareGroups = parseGroups(
    field(
      serverMessage,
      isTLS13
        ? "Server Key Share"
        : "Server Public Key Share"
    )
  );

  let status: AssessmentStatus = "UNKNOWN";

  if (
    selectedGroup &&
    shareGroups.length > 0
  ) {

    status =
      shareGroups.length === 1 &&
      shareGroups[0] === selectedGroup
        ? "PASS"
        : "FAIL";

  }

  return createFinding(
    scenario,
    "server-key-share-consistency",
    "Server Key Share Consistency",
    "KEY_EXCHANGE",
    status,
    selectedGroup,
    status === "PASS"
      ? "The reported server key share group matches the selected group."
      : status === "FAIL"
        ? "The reported server key share conflicts with the selected group."
        : "Server key share metadata is insufficient."
  );

}


// ==========================================
// 6. Consolidated Consistency Assessment
// ==========================================

export function assessHandshakeConsistency(
  scenario: HandshakeScenario
): SecurityFinding[] {

  return [

    assessProtocolConsistency(scenario),

    assessRetryConsistency(scenario),

    scenario.version === "TLS 1.3"
      ? assessTLS13ClientKeyShare(scenario)
      : assessTLS12ClientKeyExchange(scenario),

    assessServerKeyShare(scenario),

  ];

}
