import type {
  HandshakeScenario,
} from "../types/handshake";

import type {
  ForwardSecrecyStatus,
  SecurityFinding,
} from "../types/securityAssessment";

import {
  analyzeNegotiation,
} from "./negotiationEngine";

import {
  assessHandshakeConsistency,
} from "./handshakeConsistencyEngine";

import {
  references,
} from "../data/cryptographicAlgorithms";


export interface ForwardSecrecyContextResult {

  status: ForwardSecrecyStatus;

  baselineStatus: ForwardSecrecyStatus;

  blockingChecks: string[];

  description: string;

}


// ==========================================
// 1. Relevant Negotiation Checks
// ==========================================

function getNegotiationBlockers(
  scenario: HandshakeScenario,
  baselineStatus: ForwardSecrecyStatus
): string[] {

  const negotiation =
    analyzeNegotiation(scenario);

  const requiredIds = new Set([
    "protocol",
    "cipher-suite",
  ]);

  if (baselineStatus !== "NOT_SUPPORTED") {

    requiredIds.add("key-exchange");

  }

  const blockers: string[] = [];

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

  return blockers;

}


// ==========================================
// 2. Handshake Consistency Checks
// ==========================================

function getConsistencyBlockers(
  scenario: HandshakeScenario,
  baselineStatus: ForwardSecrecyStatus
): string[] {

  const findings =
    assessHandshakeConsistency(scenario);

  return findings
    .filter(finding => {

      if (
        baselineStatus === "NOT_SUPPORTED" &&
        finding.category === "KEY_EXCHANGE"
      ) {

        return false;

      }

      return finding.status !== "PASS";

    })
    .map(
      finding => `consistency:${finding.id}`
    );

}


// ==========================================
// 3. Forward Secrecy Context Assessment
// ==========================================

export function assessForwardSecrecyContext(
  scenario: HandshakeScenario,
  baselineStatus: ForwardSecrecyStatus
): ForwardSecrecyContextResult {

  const blockingChecks = [

    ...getNegotiationBlockers(
      scenario,
      baselineStatus
    ),

    ...getConsistencyBlockers(
      scenario,
      baselineStatus
    ),

  ];

  if (blockingChecks.length > 0) {

    return {

      status: "UNKNOWN",

      baselineStatus,

      blockingChecks,

      description:
        "Forward secrecy cannot be reliably classified " +
        "because relevant handshake metadata is " +
        "missing or inconsistent.",

    };

  }

  if (baselineStatus === "NOT_SUPPORTED") {

    return {

      status: "NOT_SUPPORTED",

      baselineStatus,

      blockingChecks: [],

      description:
        "The reported key exchange configuration " +
        "does not support forward secrecy.",

    };

  }

  if (
    baselineStatus === "SUPPORTED" ||
    baselineStatus === "CONDITIONAL"
  ) {

    return {

      status: "CONDITIONAL",

      baselineStatus,

      blockingChecks: [],

      description:
        "The reported algorithms and modeled " +
        "handshake metadata are consistent with " +
        "forward secrecy support. Actual forward " +
        "secrecy is not independently verified.",

    };

  }

  return {

    status: "UNKNOWN",

    baselineStatus,

    blockingChecks: [],

    description:
      "The available algorithm metadata is " +
      "insufficient to classify forward secrecy.",

  };

}


// ==========================================
// 4. Security Finding
// ==========================================

export function createForwardSecrecyContextFinding(
  scenario: HandshakeScenario,
  result: ForwardSecrecyContextResult
): SecurityFinding {

  return {

    id: "forward-secrecy-context",

    title: "Forward Secrecy Context",

    category: "KEY_EXCHANGE",

    severity:
      result.status === "NOT_SUPPORTED"
        ? "HIGH"
        : result.status === "CONDITIONAL"
          ? "LOW"
          : "INFO",

    status:
      result.status === "NOT_SUPPORTED"
        ? "FAIL"
        : result.status === "CONDITIONAL"
          ? "WARNING"
          : "UNKNOWN",

    observedValue: result.status,

    description:
      result.description +
      (
        result.blockingChecks.length > 0
          ? " Blocking checks: " +
            result.blockingChecks.join(", ") +
            "."
          : ""
      ),

    recommendation:
      result.status === "NOT_SUPPORTED"
        ? "Prefer supported ephemeral key exchange configurations."
        : result.status === "CONDITIONAL"
          ? "Retain modern ephemeral key exchange policies."
          : "Resolve inconsistent or missing negotiation metadata before drawing security conclusions.",

    references: [

      scenario.version === "TLS 1.3"
        ? references.tls13
        : references.tls12,

    ],

  };

}
