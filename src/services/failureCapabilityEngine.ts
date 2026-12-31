import type {
  FailureScenario,
  FailureCategory,
  FailureStage,
  FailureRootCause,
  FailureReference,
} from "../types/failureIntelligence";


// ==========================================
// 1. Capability Comparison Types
// ==========================================

export type CapabilityCompatibility =
  | "COMPATIBLE"
  | "INCOMPATIBLE"
  | "UNKNOWN";

export interface CapabilityComparison {

  status: CapabilityCompatibility;

  clientValues: string[] | null;

  serverValues: string[] | null;

  commonValues: string[];

  clientOnly: string[];

  serverOnly: string[];

  description: string;

}


// ==========================================
// 2. Technical References
// ==========================================

const references: Record<string, FailureReference> = {

  tls13: {
    title: "RFC 8446 - TLS 1.3",
    url: "https://www.rfc-editor.org/rfc/rfc8446#section-4",
    section: "4",
  },

  tls12: {
    title: "RFC 5246 - TLS 1.2",
    url: "https://www.rfc-editor.org/rfc/rfc5246#section-7.4",
    section: "7.4",
  },

  groups: {
    title: "RFC 8446 - Supported Groups",
    url: "https://www.rfc-editor.org/rfc/rfc8446#section-4.2.7",
    section: "4.2.7",
  },

  keyShare: {
    title: "RFC 8446 - Key Share",
    url: "https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8",
    section: "4.2.8",
  },

  signatures: {
    title: "RFC 8446 - Signature Algorithms",
    url: "https://www.rfc-editor.org/rfc/rfc8446#section-4.2.3",
    section: "4.2.3",
  },

  alpn: {
    title: "RFC 7301 - ALPN",
    url: "https://www.rfc-editor.org/rfc/rfc7301#section-3.2",
    section: "3.2",
  },

};


// ==========================================
// 3. Compare Reported Capabilities
// ==========================================

export function compareCapabilities(
  clientValues: string[] | null,
  serverValues: string[] | null
): CapabilityComparison {

  if (
    clientValues === null ||
    serverValues === null
  ) {

    return {
      status: "UNKNOWN",

      clientValues:
        clientValues === null
          ? null
          : [...clientValues],

      serverValues:
        serverValues === null
          ? null
          : [...serverValues],

      commonValues: [],
      clientOnly: [],
      serverOnly: [],

      description:
        "One or both endpoint capability lists are unavailable.",
    };

  }

  // Exact comparison of canonical identifiers.
  // ALPN identifiers are case-sensitive.

  const client = [...new Set(clientValues)];

  const server = [...new Set(serverValues)];

  if (
    [...client, ...server].some(
      value => value.trim().length === 0
    )
  ) {

    return {
      status: "UNKNOWN",
      clientValues: client,
      serverValues: server,
      commonValues: [],
      clientOnly: [],
      serverOnly: [],
      description:
        "Capability metadata contains an invalid empty identifier.",
    };

  }

  const commonValues = client.filter(
    value => server.includes(value)
  );

  const clientOnly = client.filter(
    value => !server.includes(value)
  );

  const serverOnly = server.filter(
    value => !client.includes(value)
  );

  const compatible = commonValues.length > 0;

  return {

    status: compatible
      ? "COMPATIBLE"
      : "INCOMPATIBLE",

    clientValues: client,

    serverValues: server,

    commonValues,

    clientOnly,

    serverOnly,

    description: compatible
      ? "The reported endpoint capabilities overlap."
      : "The reported endpoint capabilities do not overlap.",

  };

}


// ==========================================
// 4. Capability Root Cause Factory
// ==========================================

function createCapabilityRootCause(
  id: string,
  title: string,
  category: FailureCategory,
  stage: FailureStage,
  comparison: CapabilityComparison,
  technicalReferences: FailureReference[]
): FailureRootCause | null {

  if (comparison.status === "COMPATIBLE") {
    return null;
  }

  const supported =
    comparison.status === "INCOMPATIBLE";

  return {

    id,

    title,

    category,

    stage,

    severity: supported
      ? "HIGH"
      : "INFO",

    confidence: supported
      ? "HIGH"
      : "UNKNOWN",

    status: supported
      ? "SUPPORTED_BY_METADATA"
      : "INSUFFICIENT_EVIDENCE",

    description: comparison.description,

    evidence: [

      {
        id: `${id}-client`,

        source: "CLIENT_CAPABILITIES",

        status: supported
          ? "SUPPORTS"
          : "INCONCLUSIVE",

        description:
          "Reported client capability list.",

        expectedValue: null,

        reportedValue:
          comparison.clientValues?.join(", ")
          ?? null,
      },

      {
        id: `${id}-server`,

        source: "SERVER_CAPABILITIES",

        status: supported
          ? "SUPPORTS"
          : "INCONCLUSIVE",

        description:
          "Reported server capability list.",

        expectedValue: null,

        reportedValue:
          comparison.serverValues?.join(", ")
          ?? null,
      },

      {
        id: `${id}-overlap`,

        source: "NEGOTIATION_METADATA",

        status: supported
          ? "SUPPORTS"
          : "INCONCLUSIVE",

        description:
          comparison.description,

        expectedValue:
          "At least one mutually supported value",

        reportedValue: supported
          ? "No common values"
          : null,
      },

    ],

    references:
      structuredClone(technicalReferences),

  };

}


// ==========================================
// 5. Protocol Compatibility
// ==========================================

export function assessProtocolFailure(
  scenario: FailureScenario
): FailureRootCause | null {

  return createCapabilityRootCause(

    "protocol-version-mismatch",

    "No Common TLS Version",

    "PROTOCOL",

    "CLIENT_HELLO",

    compareCapabilities(
      scenario.clientCapabilities.supportedVersions,
      scenario.serverCapabilities.supportedVersions
    ),

    [
      references.tls12,
      references.tls13,
    ]

  );

}


// ==========================================
// 6. Cipher Suite Compatibility
// ==========================================

export function assessCipherFailure(
  scenario: FailureScenario
): FailureRootCause | null {

  return createCapabilityRootCause(

    "cipher-suite-mismatch",

    "No Common Cipher Suite",

    "CIPHER_SUITE",

    "CLIENT_HELLO",

    compareCapabilities(
      scenario.clientCapabilities.cipherSuites,
      scenario.serverCapabilities.cipherSuites
    ),

    [
      references.tls12,
      references.tls13,
    ]

  );

}


// ==========================================
// 7. Key Exchange Group Compatibility
// ==========================================

export function assessGroupFailure(
  scenario: FailureScenario
): FailureRootCause | null {

  return createCapabilityRootCause(

    "key-exchange-group-mismatch",

    "No Common Key Exchange Group",

    "KEY_EXCHANGE",

    "KEY_ESTABLISHMENT",

    compareCapabilities(
      scenario.clientCapabilities.supportedGroups,
      scenario.serverCapabilities.supportedGroups
    ),

    [
      references.groups,
      references.keyShare,
    ]

  );

}


// ==========================================
// 8. Signature Algorithm Compatibility
// ==========================================

export function assessSignatureFailure(
  scenario: FailureScenario
): FailureRootCause | null {

  return createCapabilityRootCause(

    "signature-algorithm-mismatch",

    "No Common Signature Algorithm",

    "SIGNATURE_ALGORITHM",

    "SERVER_AUTHENTICATION",

    compareCapabilities(
      scenario.clientCapabilities.signatureAlgorithms,
      scenario.serverCapabilities.signatureAlgorithms
    ),

    [
      references.signatures,
    ]

  );

}


// ==========================================
// 9. ALPN Compatibility
// ==========================================

export function assessALPNFailure(
  scenario: FailureScenario
): FailureRootCause | null {

  const client =
    scenario.clientCapabilities.applicationProtocols;

  const server =
    scenario.serverCapabilities.applicationProtocols;

  // An endpoint not using ALPN does not
  // automatically imply a handshake failure.

  if (
    client?.length === 0 ||
    server?.length === 0
  ) {
    return null;
  }

  return createCapabilityRootCause(

    "alpn-mismatch",

    "No Common Application Protocol",

    "APPLICATION_PROTOCOL",

    "APPLICATION_PROTOCOL_NEGOTIATION",

    compareCapabilities(client, server),

    [
      references.alpn,
    ]

  );

}


// ==========================================
// 10. TLS 1.3 Key Share Consistency
// ==========================================

export function assessKeyShareFailure(
  scenario: FailureScenario
): FailureRootCause | null {

  const negotiation = scenario.negotiation;

  if (
    negotiation.selectedVersion !== "TLS 1.3"
  ) {
    return null;
  }

  const selected = negotiation.selectedGroup;

  const serverShare =
    negotiation.serverKeyShareGroup;

  const clientShares =
    negotiation.clientKeyShareGroups;

  if (!selected) {
    return null;
  }

  const serverMismatch =
    serverShare !== null &&
    serverShare !== selected;

  const clientMismatch =
    negotiation.helloRetryCount === 0 &&
    clientShares !== null &&
    !clientShares.includes(selected);

  if (!serverMismatch && !clientMismatch) {
    return null;
  }

  return {

    id: "key-share-inconsistency",

    title: "Inconsistent TLS 1.3 Key Share",

    category: "KEY_EXCHANGE",

    stage: "SERVER_HELLO",

    severity: "HIGH",

    confidence: "HIGH",

    status: "SUPPORTED_BY_METADATA",

    description:
      "Reported key share metadata is inconsistent with the selected group.",

    evidence: [

      ...(serverMismatch
        ? [{
            id: "server-key-share-mismatch",
            source: "NEGOTIATION_METADATA" as const,
            status: "SUPPORTS" as const,
            description:
              "The server key share group differs from the selected group.",
            expectedValue: selected,
            reportedValue: serverShare,
          }]
        : []),

      ...(clientMismatch
        ? [{
            id: "client-key-share-mismatch",
            source: "NEGOTIATION_METADATA" as const,
            status: "SUPPORTS" as const,
            description:
              "The selected group was not represented in the initial client key shares and no retry occurred.",
            expectedValue: selected,
            reportedValue:
              clientShares?.join(", ") ?? null,
          }]
        : []),

    ],

    references: [
      structuredClone(references.keyShare),
    ],

  };

}


// ==========================================
// 11. Consolidated Capability Assessment
// ==========================================

export function assessCapabilityFailures(
  scenario: FailureScenario
): FailureRootCause[] {

  const protocol = assessProtocolFailure(scenario);

  // Avoid attributing cipher and group mismatches
  // to a connection with no common TLS version.

  if (
    protocol?.status === "SUPPORTED_BY_METADATA"
  ) {
    return [protocol];
  }

  const cipher = assessCipherFailure(scenario);

  // Negotiation has already failed at cipher
  // compatibility. Later checks are not causal.

  if (
    cipher?.status === "SUPPORTED_BY_METADATA"
  ) {

    return [
      ...(protocol ? [protocol] : []),
      cipher,
    ];

  }

  const findings = [

    protocol,

    cipher,

    assessGroupFailure(scenario),

    assessSignatureFailure(scenario),

    assessALPNFailure(scenario),

    assessKeyShareFailure(scenario),

  ];

  return findings.filter(
    (finding): finding is FailureRootCause =>
      finding !== null
  );

}
