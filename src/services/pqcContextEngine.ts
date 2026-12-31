import type {
  HandshakeScenario,
} from "../types/handshake";

import type {
  PQCReadiness,
  HNDLExposure,
  SecurityFinding,
} from "../types/securityAssessment";

import {
  analyzeNegotiation,
} from "./negotiationEngine";

import {
  assessHandshakeConsistency,
} from "./handshakeConsistencyEngine";

import {
  assessAuthenticationCompatibility,
} from "./authenticationContextEngine";

import {
  references,
} from "../data/cryptographicAlgorithms";


export interface PQCContextInput {

  keyExchange: PQCReadiness;

  authentication: PQCReadiness;

}


export interface PQCContextResult {

  keyExchange: PQCReadiness;

  authentication: PQCReadiness;

  hndlExposure: HNDLExposure;

  keyExchangeBlockers: string[];

  authenticationBlockers: string[];

  description: string;

}


// ==========================================
// 1. Key Exchange Consistency
// ==========================================

function getKeyExchangeBlockers(
  scenario: HandshakeScenario
): string[] {

  const negotiation =
    analyzeNegotiation(scenario);

  const blockers: string[] = [];

  const requiredIds = [
    "protocol",
    "cipher-suite",
    "key-exchange",
  ];

  for (const id of requiredIds) {

    const parameter =
      negotiation.parameters.find(
        item => item.id === id
      );

    if (
      !parameter ||
      parameter.status !== "MATCHED"
    ) {

      blockers.push(`negotiation:${id}`);

    }

  }

  for (const parameter of negotiation.parameters) {

    if (
      parameter.id.startsWith("hrr-") &&
      parameter.status !== "MATCHED"
    ) {

      blockers.push(
        `negotiation:${parameter.id}`
      );

    }

  }

  const consistency =
    assessHandshakeConsistency(scenario);

  for (const finding of consistency) {

    if (finding.status !== "PASS") {

      blockers.push(
        `consistency:${finding.id}`
      );

    }

  }

  return [...new Set(blockers)];

}


// ==========================================
// 2. Server Authentication Consistency
// ==========================================

function getAuthenticationBlockers(
  scenario: HandshakeScenario
): string[] {

  const negotiation =
    analyzeNegotiation(scenario);

  const blockers: string[] = [];

  for (const id of [
    "protocol",
    "cipher-suite",
    "signature-scheme",
  ]) {

    const parameter =
      negotiation.parameters.find(
        item => item.id === id
      );

    if (
      !parameter ||
      parameter.status !== "MATCHED"
    ) {

      blockers.push(`negotiation:${id}`);

    }

  }

  const compatibility =
    assessAuthenticationCompatibility(
      scenario,
      "SERVER"
    );

  if (compatibility.status !== "PASS") {

    blockers.push(
      `authentication:${compatibility.id}`
    );

  }

  return [...new Set(blockers)];

}


// ==========================================
// 3. HNDL Classification
// ==========================================

export function classifyHNDLExposure(
  keyExchange: PQCReadiness
): HNDLExposure {

  switch (keyExchange) {

    case "HYBRID":

      return "MITIGATED_BY_HYBRID";

    case "POST_QUANTUM":

      return "MITIGATED_BY_PQC";

    case "CLASSICAL_ONLY":

      return "POTENTIAL_EXPOSURE";

    default:

      return "UNKNOWN";

  }

}


// ==========================================
// 4. Consolidated PQC Context
// ==========================================

export function assessPQCContext(
  scenario: HandshakeScenario,
  baseline: PQCContextInput
): PQCContextResult {

  const keyExchangeBlockers =
    getKeyExchangeBlockers(scenario);

  const authenticationBlockers =
    getAuthenticationBlockers(scenario);

  const keyExchange: PQCReadiness =
    keyExchangeBlockers.length > 0
      ? "UNKNOWN"
      : baseline.keyExchange;

  const authentication: PQCReadiness =
    authenticationBlockers.length > 0
      ? "UNKNOWN"
      : baseline.authentication;

  const hndlExposure =
    classifyHNDLExposure(keyExchange);

  let description: string;

  switch (hndlExposure) {

    case "MITIGATED_BY_HYBRID":

      description =
        "The reported hybrid key exchange metadata " +
        "is consistent with mitigation of future " +
        "quantum decryption risk. This is conditional " +
        "on correct implementation and algorithm security.";

      break;

    case "MITIGATED_BY_PQC":

      description =
        "The reported post-quantum key exchange metadata " +
        "is consistent with mitigation of future " +
        "quantum decryption risk. Actual protection " +
        "is not independently verified.";

      break;

    case "POTENTIAL_EXPOSURE":

      description =
        "The reported classical key exchange may expose " +
        "recorded encrypted traffic to future " +
        "cryptographically relevant quantum computers.";

      break;

    default:

      description =
        "Available handshake metadata is insufficient " +
        "or inconsistent. Quantum confidentiality " +
        "readiness cannot be reliably classified.";

  }

  return {

    keyExchange,

    authentication,

    hndlExposure,

    keyExchangeBlockers,

    authenticationBlockers,

    description,

  };

}


// ==========================================
// 5. Generate Context Findings
// ==========================================

export function createPQCContextFindings(
  scenario: HandshakeScenario,
  result: PQCContextResult
): SecurityFinding[] {

  const protocolReference =
    scenario.version === "TLS 1.3"
      ? references.tls13
      : references.tls12;

  const findings: SecurityFinding[] = [

    {

      id: "pqc-key-exchange-context",

      title: "Quantum Key Exchange Readiness",

      category: "KEY_EXCHANGE",

      status:
        result.keyExchange === "UNKNOWN"
          ? "UNKNOWN"
          : result.keyExchange === "CLASSICAL_ONLY"
            ? "WARNING"
            : "PASS",

      severity:
        result.keyExchange === "CLASSICAL_ONLY"
          ? "MEDIUM"
          : "INFO",

      observedValue: result.keyExchange,

      description:
        result.description +
        (
          result.keyExchangeBlockers.length > 0
            ? " Blocking checks: " +
              result.keyExchangeBlockers.join(", ") +
              "."
            : ""
        ),

      recommendation:
        "Evaluate supported post-quantum or hybrid " +
        "key exchange configurations and validate " +
        "implementation compatibility.",

      references: [protocolReference],

    },

    {

      id: "pqc-authentication-context",

      title: "Quantum Server Authentication Readiness",

      category: "SIGNATURE_SCHEME",

      status:
        result.authentication === "UNKNOWN"
          ? "UNKNOWN"
          : result.authentication === "CLASSICAL_ONLY"
            ? "WARNING"
            : "PASS",

      severity:
        result.authentication === "CLASSICAL_ONLY"
          ? "MEDIUM"
          : "INFO",

      observedValue: result.authentication,

      description:
        "Server handshake authentication readiness " +
        "is assessed independently from key exchange " +
        "and does not establish certificate chain trust." +
        (
          result.authenticationBlockers.length > 0
            ? " Blocking checks: " +
              result.authenticationBlockers.join(", ") +
              "."
            : ""
        ),

      recommendation:
        "Evaluate post-quantum signature support " +
        "across endpoints and certificate infrastructure.",

      references: [protocolReference],

    },

  ];

  return findings;

}
