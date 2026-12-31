import type {
  FailureScenario,
  FailureRootCause,
  FailureStage,
  FailureAssessmentSummary,
  FailureAssessmentResult,
  FailureAssessmentStatus,
} from "../types/failureIntelligence";

import {
  assessCapabilityFailures,
} from "./failureCapabilityEngine";

import {
  assessCertificateFailures,
} from "./failureCertificateEngine";

import {
  assessFailureSequence,
  correlateTLSAlert,
} from "./failureCorrelationEngine";

import {
  findTLSAlertByCode,
  findTLSAlertByName,
  normalizeAlertName,
  isNonFailureAlert,
} from "../data/tlsAlerts";


// ==========================================
// 1. Stage Correlation
// ==========================================

export type StageCorrelationStatus =
  | "CONSISTENT"
  | "INCONCLUSIVE"
  | "CONFLICTING";


export function correlateFailureStage(
  reported: FailureStage,
  finding: FailureRootCause
): StageCorrelationStatus {

  if (
    reported === "UNKNOWN" ||
    finding.stage === "UNKNOWN"
  ) {
    return "INCONCLUSIVE";
  }

  if (reported === finding.stage) {
    return "CONSISTENT";
  }

  // Logical compatibility checks can fail
  // during ClientHello processing.

  if (
    reported === "CLIENT_HELLO" &&
    [
      "protocol-version-mismatch",
      "cipher-suite-mismatch",
      "key-exchange-group-mismatch",
      "signature-algorithm-mismatch",
      "alpn-mismatch",
    ].includes(finding.id)
  ) {
    return "CONSISTENT";
  }

  if (
    reported === "SERVER_HELLO" &&
    finding.stage === "KEY_ESTABLISHMENT"
  ) {
    return "CONSISTENT";
  }

  if (
    reported === "CLIENT_HELLO" &&
    finding.stage === "CLIENT_AUTHENTICATION"
  ) {
    return "CONFLICTING";
  }

  if (
    reported === "CLIENT_HELLO" &&
    finding.category === "CERTIFICATE"
  ) {
    return "CONFLICTING";
  }

  // Different stage labels do not necessarily
  // establish a protocol contradiction.

  return "INCONCLUSIVE";

}


// ==========================================
// 2. Deduplicate Findings
// ==========================================

export function deduplicateRootCauses(
  findings: FailureRootCause[]
): FailureRootCause[] {

  const unique = new Map<
    string,
    FailureRootCause
  >();

  for (const original of findings) {

    const finding = structuredClone(original);

    const existing = unique.get(finding.id);

    if (!existing) {

      unique.set(finding.id, finding);

      continue;

    }

    const evidenceIds = new Set(
      existing.evidence.map(item => item.id)
    );

    for (const evidence of finding.evidence) {

      if (!evidenceIds.has(evidence.id)) {

        existing.evidence.push(evidence);

        evidenceIds.add(evidence.id);

      }

    }

    const referenceKeys = new Set(
      existing.references.map(
        item => `${item.url}|${item.section ?? ""}`
      )
    );

    for (const reference of finding.references) {

      const key =
        `${reference.url}|${reference.section ?? ""}`;

      if (!referenceKeys.has(key)) {

        existing.references.push(reference);

        referenceKeys.add(key);

      }

    }

    // Conflicting duplicate assessments must
    // not silently become a confirmed cause.

    if (existing.status !== finding.status) {

      existing.status = "POSSIBLE";

      existing.confidence = "LOW";

      existing.description +=
        " Duplicate assessments disagree.";

    }

  }

  return [...unique.values()];

}


// ==========================================
// 3. Global Alert Metadata Validation
// ==========================================

export function validateFailureAlert(
  scenario: FailureScenario
): string[] {

  const alert = scenario.alert;

  if (!alert) {
    return [];
  }

  const conflicts: string[] = [];

  const definition =
    alert.code === null
      ? findTLSAlertByName(alert.description)
      : findTLSAlertByCode(alert.code);

  if (
    definition &&
    normalizeAlertName(alert.description) !==
      definition.name
  ) {

    conflicts.push(
      "Reported alert name and code disagree."
    );

  }

  if (
    alert.sender !== null &&
    alert.receiver !== null &&
    alert.sender === alert.receiver
  ) {

    conflicts.push(
      "Alert sender and receiver are identical."
    );

  }

  if (
    definition &&
    scenario.negotiation.selectedVersion !== null &&
    !definition.applicableVersions.includes(
      scenario.negotiation.selectedVersion
    )
  ) {

    conflicts.push(
      "Reported alert is incompatible with the selected TLS version in this model."
    );

  }

  if (
    definition?.code === 116 &&
    alert.sender === "CLIENT"
  ) {

    conflicts.push(
      "certificate_required must originate from the server."
    );

  }

  if (
    definition?.code === 120 &&
    alert.sender === "CLIENT"
  ) {

    conflicts.push(
      "The modeled ALPN failure alert must originate from the server."
    );

  }

  const timelineAlerts =
    scenario.messages.filter(
      message => message.name === "Alert"
    );

  if (timelineAlerts.length > 0) {

    const last =
      timelineAlerts[timelineAlerts.length - 1];

    const code = last.fields.find(
      field => field.name === "Alert Code"
    )?.value;

    const name = last.fields.find(
      field => field.name === "Alert Description"
    )?.value;

    const level = last.fields.find(
      field => field.name === "Alert Level"
    )?.value;

    if (
      code !== undefined &&
      alert.code !== null &&
      code !== String(alert.code)
    ) {

      conflicts.push(
        "Timeline alert code disagrees with reported alert metadata."
      );

    }

    if (
      name !== undefined &&
      normalizeAlertName(name) !==
        normalizeAlertName(alert.description)
    ) {

      conflicts.push(
        "Timeline alert description disagrees with reported alert metadata."
      );

    }

    if (
      level !== undefined &&
      alert.level !== "UNKNOWN" &&
      level !== alert.level
    ) {

      conflicts.push(
        "Timeline alert level disagrees with reported alert metadata."
      );

    }

    if (
      alert.sender !== null &&
      last.sender !== alert.sender
    ) {

      conflicts.push(
        "Timeline alert sender disagrees with reported alert metadata."
      );

    }

    if (
      alert.receiver !== null &&
      last.receiver !== alert.receiver
    ) {

      conflicts.push(
        "Timeline alert receiver disagrees with reported alert metadata."
      );

    }

    if (
      alert.visibility !== "UNKNOWN" &&
      last.protection !== alert.visibility
    ) {

      conflicts.push(
        "Timeline alert protection disagrees with reported alert metadata."
      );

    }

  }

  return conflicts;

}


// ==========================================
// 4. Diagnostic Ranking
// ==========================================

const statusRank: Record<
  FailureRootCause["status"],
  number
> = {

  SUPPORTED_BY_METADATA: 3,
  POSSIBLE: 2,
  INSUFFICIENT_EVIDENCE: 1,
  CONTRADICTED: 0,

};


const confidenceRank: Record<
  FailureRootCause["confidence"],
  number
> = {

  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  UNKNOWN: 0,

};


export function rankRootCauses(
  findings: FailureRootCause[]
): FailureRootCause[] {

  return structuredClone(findings).sort(
    (left, right) =>

      statusRank[right.status] -
        statusRank[left.status] ||

      confidenceRank[right.confidence] -
        confidenceRank[left.confidence] ||

      left.id.localeCompare(right.id)

  );

}


// ==========================================
// 5. Assessment Summary
// ==========================================

export function summarizeFailureFindings(
  findings: FailureRootCause[]
): FailureAssessmentSummary {

  return {

    totalRootCauses: findings.length,

    supportedRootCauses:
      findings.filter(
        item =>
          item.status === "SUPPORTED_BY_METADATA"
      ).length,

    possibleRootCauses:
      findings.filter(
        item => item.status === "POSSIBLE"
      ).length,

    insufficientEvidence:
      findings.filter(
        item =>
          item.status === "INSUFFICIENT_EVIDENCE"
      ).length,

    contradictedRootCauses:
      findings.filter(
        item => item.status === "CONTRADICTED"
      ).length,

    totalRemediations: 0,

  };

}


// ==========================================
// 6. Consolidated Assessment
// ==========================================

export function assessFailure(
  scenario: FailureScenario
): FailureAssessmentResult {

  const limitations: string[] = [

    "This assessment uses simulated metadata only.",

    "TLS alerts do not independently prove a root cause.",

    "No live connection or cryptographic verification is performed.",

    "The diagnostic rules are not a complete TLS state machine.",

  ];

  const alertConflicts =
    validateFailureAlert(scenario);

  limitations.push(...alertConflicts);

  const findings = deduplicateRootCauses([

    ...assessCapabilityFailures(scenario),

    ...assessCertificateFailures(scenario),

    ...assessFailureSequence(scenario),

  ]);

  const corroborated = new Set<string>();

  let correlationConflict = false;

  for (const finding of findings) {

    const correlation =
      correlateTLSAlert(scenario, finding);

    const stage = correlateFailureStage(
      scenario.reportedFailureStage,
      finding
    );

    // Preserve independent diagnostic evidence.
    // Do not promote a candidate based on an alert.

    finding.evidence.push(
      ...correlation.evidence.map(evidence => ({

        ...evidence,

        status:
          alertConflicts.length > 0
            ? "INCONCLUSIVE" as const
            : evidence.status,

      }))
    );

    finding.evidence.push({

      id: `${finding.id}-stage-correlation`,

      source: "HANDSHAKE_SEQUENCE",

      status:
        stage === "CONSISTENT"
          ? "SUPPORTS"
          : stage === "CONFLICTING"
            ? "CONTRADICTS"
            : "INCONCLUSIVE",

      description:
        `Failure stage correlation: ${stage}`,

      expectedValue: finding.stage,

      reportedValue:
        scenario.reportedFailureStage,

    });

    if (
      correlation.status === "CONFLICTING" ||
      stage === "CONFLICTING"
    ) {

      if (
        finding.status === "SUPPORTED_BY_METADATA" ||
        finding.status === "POSSIBLE"
      ) {

        correlationConflict = true;

        finding.status = "POSSIBLE";

        finding.confidence = "LOW";

        limitations.push(
          `${finding.title}: conflicting diagnostic context.`
        );

      }

    }

    if (
      correlation.status === "CONSISTENT" &&
      stage !== "CONFLICTING" &&
      alertConflicts.length === 0
    ) {

      corroborated.add(finding.id);

    }

  }

  const ranked = rankRootCauses(findings);

  const supported = ranked.filter(
    item => item.status === "SUPPORTED_BY_METADATA"
  );

  const possible = ranked.filter(
    item => item.status === "POSSIBLE"
  );

  const alert = scenario.alert;

  const alertDefinition = alert
    ? alert.code === null
      ? findTLSAlertByName(alert.description)
      : findTLSAlertByCode(alert.code)
    : undefined;

  const nonFailureAlert =
    alertDefinition !== undefined &&
    isNonFailureAlert(alertDefinition.code);

  const genericAlert =
    alertDefinition?.code === 40 ||
    alertDefinition?.code === 71;

  const specificMatches = supported.filter(
    item => corroborated.has(item.id)
  );

  let primaryRootCauseId: string | null = null;

  let status: FailureAssessmentStatus =
    "INSUFFICIENT_EVIDENCE";

  const hasConflict =
    alertConflicts.length > 0 ||
    correlationConflict;

  if (
    supported.length > 0 ||
    possible.length > 0
  ) {

    status = "POSSIBLE_ROOT_CAUSE";

    if (!hasConflict && !nonFailureAlert) {

      if (
        supported.length === 1 &&
        possible.length === 0
      ) {

        primaryRootCauseId = supported[0].id;

        status = "ROOT_CAUSE_IDENTIFIED";

      } else if (
        specificMatches.length === 1 &&
        !genericAlert &&
        possible.length === 0
      ) {

        primaryRootCauseId =
          specificMatches[0].id;

        status = "ROOT_CAUSE_IDENTIFIED";

        limitations.push(
          "Other metadata-supported findings remain possible contributing issues."
        );

      }

    }

  }

  if (
    supported.length + possible.length > 1 &&
    primaryRootCauseId === null
  ) {

    limitations.push(
      "Multiple candidate causes exist; a unique primary cause cannot be established."
    );

  }

  if (nonFailureAlert) {

    limitations.push(
      "The reported alert does not independently indicate a TLS protocol failure."
    );

  }

  if (!alert) {

    limitations.push(
      "No TLS alert was reported."
    );

  } else if (!alertDefinition) {

    limitations.push(
      "The reported TLS alert is not recognized."
    );

  }

  if (
    scenario.reportedFailureStage === "UNKNOWN"
  ) {

    limitations.push(
      "The reported failure stage is unknown."
    );

  }

  return {

    scenarioId: scenario.id,

    source: scenario.source,

    status,

    alert: structuredClone(scenario.alert),

    failureStage:
      scenario.reportedFailureStage,

    reportingEndpoint:
      scenario.alert?.sender ?? null,

    primaryRootCauseId,

    rootCauses: ranked,

    remediations: [],

    summary:
      summarizeFailureFindings(ranked),

    limitations: [...new Set(limitations)],

  };

}
