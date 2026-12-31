import type {
  PQCScenario,
  PQCFinding,
  PQCReadinessStatus,
  PQCReadinessDimensions,
  PQCExposureAssessment,
  PQCAssessmentSummary,
  PQCAssessmentResult,
} from "../types/pqcIntelligence";

import {
  assessPQCKeyEstablishment,
} from "./pqcKeyEstablishmentEngine";

import {
  assessPQCServerAuthentication,
  assessPQCClientAuthentication,
} from "./pqcHandshakeAuthenticationEngine";

import {
  assessPQCServerCertificateChain,
  assessPQCClientCertificateChain,
} from "./pqcCertificateChainEngine";

import {
  assessPQCQuantumExposure,
} from "./pqcQuantumExposureEngine";

import {
  generatePQCMigrationRecommendations,
} from "./pqcMigrationEngine";


// ==========================================
// 1. Detailed Assessment Model
// ==========================================

export interface DetailedPQCAssessment {

  assessment: PQCAssessmentResult;

  keyEstablishment: ReturnType<
    typeof assessPQCKeyEstablishment
  >;

  serverAuthentication: ReturnType<
    typeof assessPQCServerAuthentication
  >;

  clientAuthentication: ReturnType<
    typeof assessPQCClientAuthentication
  >;

  serverCertificateChain: ReturnType<
    typeof assessPQCServerCertificateChain
  >;

  clientCertificateChain: ReturnType<
    typeof assessPQCClientCertificateChain
  >;

  quantumExposure: ReturnType<
    typeof assessPQCQuantumExposure
  >;

}


// ==========================================
// 2. Overall Readiness Classification
// ==========================================

export function determineOverallPQCReadiness(
  readiness: PQCReadinessDimensions,
  findings: PQCFinding[] = []
): PQCReadinessStatus {

  if (
    findings.some(
      item => item.status === "FAIL"
    )
  ) {

    return "UNKNOWN";

  }

  const clientAuth =
    readiness.clientHandshakeAuthentication;

  const clientChain =
    readiness.clientCertificateChain;

  if (

    (clientAuth === "NOT_APPLICABLE") !==

    (clientChain === "NOT_APPLICABLE")

  ) {

    return "UNKNOWN";

  }

  const authenticationDimensions = [

    readiness.serverHandshakeAuthentication,

    readiness.serverCertificateChain,

    clientAuth,

    clientChain,

  ].filter(
    item => item !== "NOT_APPLICABLE"
  );

  const dimensions = [

    readiness.keyEstablishment,

    ...authenticationDimensions,

  ];

  if (
    dimensions.includes("UNKNOWN")
  ) {

    return "UNKNOWN";

  }

  if (
    ![
      "CLASSICAL_ONLY",
      "HYBRID_READY",
      "POST_QUANTUM_READY",
    ].includes(readiness.keyEstablishment)
  ) {

    return "UNKNOWN";

  }

  if (

    authenticationDimensions.some(
      item =>
        ![
          "CLASSICAL_ONLY",
          "PARTIALLY_READY",
          "POST_QUANTUM_READY",
        ].includes(item)
    )

  ) {

    return "UNKNOWN";

  }

  if (

    dimensions.every(
      item => item === "CLASSICAL_ONLY"
    )

  ) {

    return "CLASSICAL_ONLY";

  }

  if (

    dimensions.every(
      item => item === "POST_QUANTUM_READY"
    )

  ) {

    return "POST_QUANTUM_READY";

  }

  if (

    readiness.keyEstablishment ===
      "HYBRID_READY" &&

    authenticationDimensions.every(
      item => item === "POST_QUANTUM_READY"
    )

  ) {

    return "HYBRID_READY";

  }

  return "PARTIALLY_READY";

}


// ==========================================
// 3. Finding Summary
// ==========================================

export function summarizePQCFindings(
  findings: PQCFinding[],
  totalRecommendations = 0
): PQCAssessmentSummary {

  return {

    totalFindings: findings.length,

    passed: findings.filter(
      item => item.status === "PASS"
    ).length,

    warnings: findings.filter(
      item => item.status === "WARNING"
    ).length,

    failed: findings.filter(
      item => item.status === "FAIL"
    ).length,

    unknown: findings.filter(
      item => item.status === "UNKNOWN"
    ).length,

    notApplicable: findings.filter(
      item => item.status === "NOT_APPLICABLE"
    ).length,

    totalRecommendations,

  };

}


// ==========================================
// 4. Cross-Assessment Consistency
// ==========================================

export function assessPQCCrossConsistency(
  scenario: PQCScenario
): PQCFinding[] {

  const findings: PQCFinding[] = [];

  const server =
    scenario.serverAuthentication;

  const client =
    scenario.clientAuthentication;

  const completed =
    scenario.negotiation.handshakeCompleted;

  const policy =
    scenario.clientAuthenticationPolicy;

  function add(
    id: string,
    title: string,
    description: string
  ): void {

    findings.push({

      id: `pqc-cross-${id}`,

      title,

      category: "COMPATIBILITY",

      status: "FAIL",

      severity: "HIGH",

      confidence: "HIGH",

      description,

      evidence: [

        {

          id: `pqc-cross-evidence-${id}`,

          source: "NEGOTIATION_METADATA",

          status: "CONTRADICTS",

          description,

          reportedValue: null,

        },

      ],

      references: [

        {

          title: "RFC 8446 - TLS 1.3",

          url:
            "https://www.rfc-editor.org/rfc/rfc8446",

        },

      ],

    });

  }

  if (completed === true) {

    if (

      server.trustValidated === false ||

      server.identityValidated === false

    ) {

      add(

        "server-validation",

        "Completed handshake and failed server validation",

        "The simulation reports handshake completion alongside failed server trust or identity validation. Successful authenticated TLS cannot be established from this combination."

      );

    }

    if (

      policy === "REQUIRED" &&

      (
        client === null ||

        client.certificateChain?.length === 0
      )

    ) {

      add(

        "required-client-authentication",

        "Missing required client authentication",

        "The simulation reports a completed handshake but lacks required client authentication metadata or reports an empty client certificate chain."

      );

    }

    if (

      client !== null &&

      (
        client.trustValidated === false ||

        client.identityValidated === false
      )

    ) {

      add(

        "client-validation",

        "Completed handshake and failed client validation",

        "The simulation reports handshake completion alongside failed client certificate trust or identity validation."

      );

    }

  }

  return findings;

}


// ==========================================
// 5. Quantum Exposure Adapter
// ==========================================

export function buildPQCExposureAssessment(
  exposure: ReturnType<
    typeof assessPQCQuantumExposure
  >,
  blocked = false
): PQCExposureAssessment {

  const result: PQCExposureAssessment = {

    status: "UNKNOWN",

    confidence: "UNKNOWN",

    description:
      exposure.confidentiality.description,

    limitations: [
      ...exposure.limitations,
    ],

    references: structuredClone(
      exposure.references
    ),

  };

  if (blocked) {

    result.description =

      "Consolidated assessment contains failed validation checks. Quantum confidentiality mitigation cannot be established for the overall connection.";

    return result;

  }

  switch (exposure.confidentiality.exposure) {

    case "POTENTIAL_EXPOSURE":

      result.status =
        "POTENTIAL_EXPOSURE";

      result.confidence =
        "HIGH";

      break;

    case "CONDITIONALLY_MITIGATED_BY_HYBRID":

      result.status =
        "MITIGATED_BY_HYBRID";

      result.confidence =
        "MEDIUM";

      break;

    case "CONDITIONALLY_MITIGATED_BY_PQC":

      result.status =
        "MITIGATED_BY_PQC";

      result.confidence =
        "MEDIUM";

      break;

    case "UNKNOWN":

      break;

  }

  return result;

}


// ==========================================
// 6. Consolidated Assessment
// ==========================================

export function assessDetailedPQC(
  scenario: PQCScenario
): DetailedPQCAssessment {

  const keyEstablishment =
    assessPQCKeyEstablishment(scenario);

  const serverAuthentication =
    assessPQCServerAuthentication(scenario);

  const clientAuthentication =
    assessPQCClientAuthentication(scenario);

  const serverCertificateChain =
    assessPQCServerCertificateChain(scenario);

  const clientCertificateChain =
    assessPQCClientCertificateChain(scenario);

  const quantumExposure =
    assessPQCQuantumExposure(scenario);

  const crossFindings =
    assessPQCCrossConsistency(scenario);

  const findings = [

    ...keyEstablishment.findings,

    ...serverAuthentication.findings,

    ...clientAuthentication.findings,

    ...serverCertificateChain.findings,

    ...clientCertificateChain.findings,

    ...crossFindings,

  ];

  const readiness: PQCReadinessDimensions = {

    keyEstablishment:
      keyEstablishment.readiness,

    serverHandshakeAuthentication:

      serverAuthentication.readiness ===
        "NOT_APPLICABLE"

        ? "UNKNOWN"

        : serverAuthentication.readiness,

    clientHandshakeAuthentication:
      clientAuthentication.readiness,

    serverCertificateChain:

      serverCertificateChain.readiness ===
        "NOT_APPLICABLE"

        ? "UNKNOWN"

        : serverCertificateChain.readiness,

    clientCertificateChain:
      clientCertificateChain.readiness,

  };

  const overallReadiness =
    determineOverallPQCReadiness(
      readiness,
      findings
    );

  const blocked = findings.some(
    item => item.status === "FAIL"
  );

  let recommendations =
    generatePQCMigrationRecommendations(
      scenario
    );

  if (blocked) {

    const blocker = recommendations.find(
      item =>
        item.id === "resolve-assessment-failures"
    );

    if (blocker) {

      recommendations = [blocker];

    } else {

      recommendations = [

        {

          id: "resolve-assessment-failures",

          title:
            "Resolve failed assessment checks",

          priority: "IMMEDIATE",

          target: "BOTH",

          description:
            "Resolve failed consolidated assessment checks before relying on readiness conclusions.",

          validationSteps: [

            "Review failed assessment findings.",

            "Verify reported handshake completion.",

            "Review certificate validation metadata.",

          ],

          securityConsiderations: [

            "Do not bypass certificate validation.",

            "Do not weaken TLS security requirements.",

          ],

          references: [

            {

              title: "RFC 8446 - TLS 1.3",

              url:
                "https://www.rfc-editor.org/rfc/rfc8446",

            },

          ],

        },

      ];

    }

  }

  const assessment: PQCAssessmentResult = {

    scenarioId: scenario.id,

    source: scenario.source,

    deploymentMode:
      keyEstablishment.deploymentMode,

    overallReadiness,

    readiness,

    quantumExposure:
      buildPQCExposureAssessment(
        quantumExposure,
        blocked
      ),

    findings,

    recommendations,

    summary:
      summarizePQCFindings(
        findings,
        recommendations.length
      ),

    limitations: [

      ...new Set([

        ...keyEstablishment.limitations,

        ...serverAuthentication.limitations,

        ...clientAuthentication.limitations,

        ...serverCertificateChain.limitations,

        ...clientCertificateChain.limitations,

        ...quantumExposure.limitations,

        "This assessment applies only to the modeled TLS endpoint.",

        "Simulated results do not establish live endpoint support.",

        "No application-level cryptographic operations are performed.",

        "Overall readiness is a conservative metadata classification.",

      ]),

    ],

  };

  return {

    assessment,

    keyEstablishment,

    serverAuthentication,

    clientAuthentication,

    serverCertificateChain,

    clientCertificateChain,

    quantumExposure,

  };

}


// ==========================================
// 7. Public Assessment Interface
// ==========================================

export function assessPQC(
  scenario: PQCScenario
): PQCAssessmentResult {

  return assessDetailedPQC(
    scenario
  ).assessment;

}
