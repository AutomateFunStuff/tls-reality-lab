import type {
  FailureScenario,
  FailureRootCause,
  DiagnosticEvidence,
} from "../types/failureIntelligence";

import {
  findTLSAlertByCode,
  findTLSAlertByName,
  normalizeAlertName,
  isNonFailureAlert,
} from "../data/tlsAlerts";


// ==========================================
// 1. Correlation Types
// ==========================================

export type AlertCorrelationStatus =
  | "CONSISTENT"
  | "CONFLICTING"
  | "INCONCLUSIVE"
  | "NOT_APPLICABLE";

export interface AlertCorrelationResult {

  rootCauseId: string;

  status: AlertCorrelationStatus;

  alertCode: number | null;

  description: string;

  evidence: DiagnosticEvidence[];

}


// ==========================================
// 2. Technical References
// ==========================================

const sequenceReference = {

  title: "RFC 8446 - TLS 1.3 Handshake Protocol",

  url: "https://www.rfc-editor.org/rfc/rfc8446#section-4",

  section: "4",

};


// ==========================================
// 3. Handshake Sequence Finding
// ==========================================

function createSequenceFinding(
  id: string,
  title: string,
  description: string,
  expected: string,
  reported: string
): FailureRootCause {

  return {

    id,

    title,

    category: "HANDSHAKE_SEQUENCE",

    stage: "UNKNOWN",

    severity: "HIGH",

    confidence: "HIGH",

    status: "SUPPORTED_BY_METADATA",

    description,

    evidence: [

      {
        id: `${id}-evidence`,

        source: "HANDSHAKE_SEQUENCE",

        status: "SUPPORTS",

        description,

        expectedValue: expected,

        reportedValue: reported,
      },

    ],

    references: [
      structuredClone(sequenceReference),
    ],

  };

}


// ==========================================
// 4. TLS 1.3 Message Compatibility
// ==========================================

export function assessUnexpectedMessages(
  scenario: FailureScenario
): FailureRootCause[] {

  // An attempted version alone does not establish
  // the negotiated protocol.

  if (
    scenario.negotiation.selectedVersion !==
      "TLS 1.3" &&
    scenario.attemptedVersion !== "TLS 1.3"
  ) {
    return [];
  }

  if (
    scenario.negotiation.selectedVersion ===
    "TLS 1.2"
  ) {
    return [];
  }

  const tls12OnlyMessages = [
    "ServerHelloDone",
    "ServerKeyExchange",
    "ClientKeyExchange",
  ];

  const unexpected = scenario.messages.filter(
    message =>
      tls12OnlyMessages.includes(message.name)
  );

  return unexpected.map(message => {

    const finding = createSequenceFinding(

      `unexpected-message-${message.id}`,

      "Unexpected Handshake Message",

      `${message.name} is inconsistent with the modeled TLS 1.3 handshake.`,

      "TLS 1.3 handshake message",

      message.name

    );

    // Before version selection, the attempted
    // version does not prove TLS 1.3 was selected.

    if (
      scenario.negotiation.selectedVersion === null
    ) {

      finding.status = "POSSIBLE";

      finding.confidence = "MEDIUM";

      finding.evidence[0].status = "INCONCLUSIVE";

    }

    return finding;

  });

}


// ==========================================
// 5. Message Ordering
// ==========================================

export function assessHandshakeOrdering(
  scenario: FailureScenario
): FailureRootCause[] {

  const messages = scenario.messages;

  const findings: FailureRootCause[] = [];

  const firstAlertIndex = messages.findIndex(
    message => message.name === "Alert"
  );

  if (
    scenario.alert?.level === "FATAL" &&
    firstAlertIndex !== -1 &&
    firstAlertIndex < messages.length - 1
  ) {

    findings.push(
      createSequenceFinding(

        "messages-after-fatal-alert",

        "Messages After Fatal Alert",

        "The modeled timeline continues after its reported fatal alert.",

        "Fatal alert terminates modeled handshake",

        "Additional messages follow the alert"

      )
    );

  }

  const firstHello = messages.findIndex(
    message =>
      message.name === "ClientHello" &&
      message.sender === "CLIENT"
  );

  const serverHello = messages.findIndex(
    message =>
      message.name === "ServerHello" &&
      message.sender === "SERVER"
  );

  if (
    firstHello !== -1 &&
    serverHello !== -1 &&
    serverHello < firstHello
  ) {

    findings.push(
      createSequenceFinding(

        "server-hello-before-client-hello",

        "Invalid Hello Message Ordering",

        "ServerHello precedes ClientHello in the modeled timeline.",

        "ClientHello before ServerHello",

        "ServerHello before ClientHello"

      )
    );

  }

  return findings;

}


// ==========================================
// 6. HelloRetryRequest Consistency
// ==========================================

export function assessRetrySequence(
  scenario: FailureScenario
): FailureRootCause[] {

  const messages = scenario.messages;

  const retries = messages.filter(
    message =>
      message.name === "HelloRetryRequest" &&
      message.sender === "SERVER"
  );

  const findings: FailureRootCause[] = [];

  if (retries.length > 1) {

    findings.push(
      createSequenceFinding(

        "multiple-hello-retry-requests",

        "Multiple HelloRetryRequest Messages",

        "The modeled handshake contains more than one HelloRetryRequest.",

        "At most one HelloRetryRequest",

        String(retries.length)

      )
    );

  }

  if (
    scenario.negotiation.helloRetryCount !== null &&
    scenario.negotiation.helloRetryCount !==
      retries.length
  ) {

    findings.push(
      createSequenceFinding(

        "hello-retry-count-inconsistency",

        "HelloRetryRequest Metadata Inconsistency",

        "The reported retry count differs from the modeled timeline.",

        String(retries.length),

        String(
          scenario.negotiation.helloRetryCount
        )

      )
    );

  }

  return findings;

}


// ==========================================
// 7. Consolidated Sequence Assessment
// ==========================================

export function assessFailureSequence(
  scenario: FailureScenario
): FailureRootCause[] {

  return [

    ...assessUnexpectedMessages(scenario),

    ...assessHandshakeOrdering(scenario),

    ...assessRetrySequence(scenario),

  ];

}


// ==========================================
// 8. Specific Alert Associations
// ==========================================

const expectedAlerts: Record<string, number[]> = {

  "protocol-version-mismatch": [70, 40],

  "cipher-suite-mismatch": [40, 71],

  "key-exchange-group-mismatch": [40, 71],

  "signature-algorithm-mismatch": [40, 71],

  "key-share-inconsistency": [47],

  "server-certificate-expired": [45],

  "client-certificate-expired": [45],

  "server-certificate-not-yet-valid": [45],

  "client-certificate-not-yet-valid": [45],

  "server-certificate-untrusted": [48],

  "client-certificate-untrusted": [48],

  "required-client-certificate-missing": [116, 40],

  "server-certificate-identity-mismatch": [42, 46],

  "alpn-mismatch": [120],

};


// ==========================================
// 9. Alert Correlation Result Factory
// ==========================================

function createCorrelation(
  rootCause: FailureRootCause,
  code: number | null,
  status: AlertCorrelationStatus,
  description: string
): AlertCorrelationResult {

  return {

    rootCauseId: rootCause.id,

    status,

    alertCode: code,

    description,

    evidence: [

      {
        id: `${rootCause.id}-alert-correlation`,

        source: "TLS_ALERT",

        status:
          status === "CONSISTENT"
            ? "SUPPORTS"
            : status === "CONFLICTING"
              ? "CONTRADICTS"
              : "INCONCLUSIVE",

        description,

        expectedValue: null,

        reportedValue:
          code === null
            ? null
            : String(code),
      },

    ],

  };

}


// ==========================================
// 10. Alert Correlation
// ==========================================

export function correlateTLSAlert(
  scenario: FailureScenario,
  rootCause: FailureRootCause
): AlertCorrelationResult {

  const alert = scenario.alert;

  const result = (
    status: AlertCorrelationStatus,
    description: string
  ) => createCorrelation(
    rootCause,
    alert?.code ?? null,
    status,
    description
  );

  if (!alert) {

    return result(
      "INCONCLUSIVE",
      "No TLS alert was reported."
    );

  }

  const definition =
    alert.code === null
      ? findTLSAlertByName(alert.description)
      : findTLSAlertByCode(alert.code);

  if (!definition) {

    return result(
      "INCONCLUSIVE",
      "The reported alert is not recognized."
    );

  }

  if (
    normalizeAlertName(alert.description) !==
    definition.name
  ) {

    return result(
      "CONFLICTING",
      "The reported alert name and code disagree."
    );

  }

  if (isNonFailureAlert(definition.code)) {

    return result(
      "NOT_APPLICABLE",
      "The reported alert does not independently indicate a TLS protocol failure."
    );

  }

  const selectedVersion =
    scenario.negotiation.selectedVersion;

  if (
    selectedVersion !== null &&
    !definition.applicableVersions.includes(
      selectedVersion
    )
  ) {

    return result(
      "CONFLICTING",
      "The alert is inconsistent with the selected protocol version in this diagnostic model."
    );

  }

  if (
    alert.sender !== null &&
    alert.receiver !== null &&
    alert.sender === alert.receiver
  ) {

    return result(
      "CONFLICTING",
      "The alert sender and receiver cannot be the same endpoint."
    );

  }

  const certificateAlerts = [
    42, 43, 44, 45, 46, 48,
  ];

  if (
    certificateAlerts.includes(definition.code)
  ) {

    if (
      rootCause.stage === "SERVER_AUTHENTICATION" &&
      rootCause.category === "CERTIFICATE" &&
      alert.sender === "SERVER"
    ) {

      return result(
        "CONFLICTING",
        "The alert sender does not match the expected validating endpoint for this server certificate finding."
      );

    }

    if (
      rootCause.stage === "CLIENT_AUTHENTICATION" &&
      alert.sender === "CLIENT"
    ) {

      return result(
        "CONFLICTING",
        "The alert sender does not match the expected validating endpoint for this client certificate finding."
      );

    }

  }

  if (
    definition.code === 116 &&
    alert.sender === "CLIENT"
  ) {

    return result(
      "CONFLICTING",
      "certificate_required is a server alert in TLS 1.3."
    );

  }

  if (
    definition.code === 120 &&
    alert.sender === "CLIENT"
  ) {

    return result(
      "CONFLICTING",
      "The modeled ALPN failure alert is expected from the server."
    );

  }

  if (
    rootCause.status !== "SUPPORTED_BY_METADATA"
  ) {

    return result(
      "INCONCLUSIVE",
      "The alert cannot establish a root cause without sufficient supporting metadata."
    );

  }

  const expected =
    rootCause.id.startsWith("unexpected-message-")
      ? [10]
      : expectedAlerts[rootCause.id];

  if (
    expected?.includes(definition.code)
  ) {

    return result(
      "CONSISTENT",
      "The reported alert is consistent with this metadata-supported finding."
    );

  }

  return result(
    "INCONCLUSIVE",
    "The reported alert does not specifically corroborate this finding. Other causes or implementation behavior may be involved."
  );

}


// ==========================================
// 11. Batch Alert Correlation
// ==========================================

export function correlateFailureFindings(
  scenario: FailureScenario,
  findings: FailureRootCause[]
): AlertCorrelationResult[] {

  return findings.map(
    finding =>
      correlateTLSAlert(scenario, finding)
  );

}
