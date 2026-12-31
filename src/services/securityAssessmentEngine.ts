
import type {
  AlgorithmCategory,
  AssessmentStatus,
  FindingSeverity,
  SecurityClassification,
  SecurityAssessmentInput,
  SecurityAssessmentResult,
  SecurityAssessmentSummary,
  SecurityFinding,
  ForwardSecrecyStatus,
  PQCAssessment,
  PQCReadiness,
  HNDLExposure,
} from "../types/securityAssessment";

import type {
  HandshakeScenario,
} from "../types/handshake";

import {
  findAlgorithm,
  references,
} from "../data/cryptographicAlgorithms";

import {
  analyzeNegotiation,
} from "./negotiationEngine";

import {
  assessAuthenticationContext,
} from "./authenticationContextEngine";

import {
  assessHandshakeConsistency,
} from "./handshakeConsistencyEngine";

import {
  assessForwardSecrecyContext,
  createForwardSecrecyContextFinding,
} from "./forwardSecrecyContextEngine";

import {
  assessPQCContext,
  createPQCContextFindings,
} from "./pqcContextEngine";



// ==========================================
// 1. Classification policy
// ==========================================

const classificationPolicy: Record<
  SecurityClassification,
  {
    status: AssessmentStatus;
    severity: FindingSeverity;
  }
> = {
  MODERN: {
    status: "PASS",
    severity: "INFO",
  },

  ACCEPTABLE: {
    status: "PASS",
    severity: "INFO",
  },

  LEGACY: {
    status: "WARNING",
    severity: "MEDIUM",
  },

  DEPRECATED: {
    status: "FAIL",
    severity: "HIGH",
  },

  INSECURE: {
    status: "FAIL",
    severity: "HIGH",
  },

  UNKNOWN: {
    status: "UNKNOWN",
    severity: "INFO",
  },
};


// ==========================================
// 2. Extract handshake metadata
// ==========================================

export function extractSecurityMetadata(
  scenario: HandshakeScenario
): SecurityAssessmentInput {

  const negotiation = analyzeNegotiation(scenario);

  function selectedValue(
    id: string
  ): string | null {

    return negotiation.parameters.find(
      parameter => parameter.id === id
    )?.selected ?? null;

  }

  return {
    source: scenario.source,

    protocol: selectedValue("protocol"),

    cipherSuite: selectedValue("cipher-suite"),

    keyExchangeGroup: selectedValue("key-exchange"),

    signatureScheme: selectedValue("signature-scheme"),

    alpn: selectedValue("alpn"),
  };

}


// ==========================================
// 3. Assess individual algorithms
// ==========================================

export function assessAlgorithm(
  category: AlgorithmCategory,
  value: string | null,
  title: string
): SecurityFinding {

  const algorithm = value
    ? findAlgorithm(category, value)
    : undefined;

  if (!algorithm) {

    return {
      id: category.toLowerCase(),

      title,

      category,

      severity: "INFO",

      status: "UNKNOWN",

      observedValue: value,

      description: value
        ? "Algorithm is not recognized by the current knowledge base."
        : "Required metadata is unavailable.",

      recommendation:
        "Collect additional metadata or verify the algorithm against authoritative specifications.",

      references: [
        references.tlsRecommendations,
      ],
    };

  }

  const policy =
    classificationPolicy[algorithm.classification];

  return {
    id: category.toLowerCase(),

    title,

    category,

    severity: policy.severity,

    status: policy.status,

    observedValue: value,

    description: algorithm.description,

    recommendation: algorithm.recommendation,

    references: algorithm.references,
  };

}


// ==========================================
// 4. Protocol and algorithm compatibility
// ==========================================

function assessCompatibility(
  input: SecurityAssessmentInput
): SecurityFinding[] {

  const findings: SecurityFinding[] = [];

  const protocol = input.protocol
    ? findAlgorithm("PROTOCOL", input.protocol)
    : undefined;

  const cipher = input.cipherSuite
    ? findAlgorithm("CIPHER_SUITE", input.cipherSuite)
    : undefined;

  const signature = input.signatureScheme
    ? findAlgorithm(
        "SIGNATURE_SCHEME",
        input.signatureScheme
      )
    : undefined;

  if (protocol && cipher) {

    const tls13Cipher =
      cipher.id.startsWith("tls13-");

    const incompatible =
      (protocol.id === "tls13" && !tls13Cipher) ||
      (protocol.id !== "tls13" && tls13Cipher);

    if (incompatible) {

      findings.push({
        id: "protocol-cipher-compatibility",

        title: "Protocol and Cipher Compatibility",

        category: "CIPHER_SUITE",

        severity: "HIGH",

        status: "FAIL",

        observedValue: input.cipherSuite,

        description:
          "The cipher suite is incompatible with the reported TLS protocol version.",

        recommendation:
          "Verify the selected protocol and cipher suite metadata.",

        references: [
          references.tls13,
          references.tls12,
        ],
      });

    }

  }

  if (
    protocol?.id === "tls13" &&
    signature?.name.startsWith("rsa_pkcs1_")
  ) {

    findings.push({
      id: "tls13-signature-compatibility",

      title: "TLS 1.3 Signature Compatibility",

      category: "SIGNATURE_SCHEME",

      severity: "HIGH",

      status: "FAIL",

      observedValue: input.signatureScheme,

      description:
        "RSA PKCS#1 v1.5 is not permitted for TLS 1.3 CertificateVerify signatures.",

      recommendation:
        "Use a compatible signature scheme such as RSA-PSS.",

      references: [
        references.tls13,
      ],
    });

  }

  return findings;

}


// ==========================================
// 5. Authenticated encryption assessment
// ==========================================

function assessEncryption(
  input: SecurityAssessmentInput
): SecurityFinding {

  const cipher = input.cipherSuite
    ? findAlgorithm("CIPHER_SUITE", input.cipherSuite)
    : undefined;

  const aead = cipher?.authenticatedEncryption;

  const status: AssessmentStatus =
    aead === true
      ? "PASS"
      : aead === false
        ? "WARNING"
        : "UNKNOWN";

  return {
    id: "authenticated-encryption",

    title: "AEAD Record Protection",

    category: "SYMMETRIC_ENCRYPTION",

    severity:
      status === "WARNING" ? "MEDIUM" : "INFO",

    status,

    observedValue: input.cipherSuite,

    description:
      aead === true
        ? "The selected cipher suite uses AEAD record protection."
        : aead === false
          ? "The selected cipher suite does not use AEAD."
          : "Record protection properties could not be determined.",

    recommendation:
      aead === true
        ? "Retain modern AEAD cipher suites."
        : "Prefer AES-GCM or ChaCha20-Poly1305 where supported.",

    references: [
      references.tlsRecommendations,
    ],
  };

}


// ==========================================
// 6. Forward secrecy assessment
// ==========================================

export function assessForwardSecrecy(
  input: SecurityAssessmentInput
): ForwardSecrecyStatus {

  const protocol = input.protocol
    ? findAlgorithm("PROTOCOL", input.protocol)
    : undefined;

  const cipher = input.cipherSuite
    ? findAlgorithm("CIPHER_SUITE", input.cipherSuite)
    : undefined;

  const group = input.keyExchangeGroup
    ? findAlgorithm(
        "KEY_EXCHANGE",
        input.keyExchangeGroup
      )
    : undefined;

  if (!protocol || !cipher) {
    return "UNKNOWN";
  }

  if (protocol.id === "tls13") {

    if (!cipher.id.startsWith("tls13-")) {
      return "UNKNOWN";
    }

    return group?.forwardSecrecy === "CONDITIONAL"
      ? "CONDITIONAL"
      : "UNKNOWN";

  }

  if (protocol.id === "tls12") {

    if (cipher.id.startsWith("tls13-")) {
      return "UNKNOWN";
    }

    if (cipher.forwardSecrecy === "NOT_SUPPORTED") {
      return "NOT_SUPPORTED";
    }

    if (cipher.forwardSecrecy === "SUPPORTED") {
      return "CONDITIONAL";
    }

  }

  return "UNKNOWN";

}


function createForwardSecrecyFinding(
  input: SecurityAssessmentInput,
  forwardSecrecy: ForwardSecrecyStatus
): SecurityFinding {

  const status: AssessmentStatus =
    forwardSecrecy === "SUPPORTED"
      ? "PASS"
      : forwardSecrecy === "NOT_SUPPORTED"
        ? "FAIL"
        : forwardSecrecy === "CONDITIONAL"
          ? "WARNING"
          : "UNKNOWN";

  const descriptions: Record<
    ForwardSecrecyStatus,
    string
  > = {

    SUPPORTED:
      "Forward secrecy is supported.",

    NOT_SUPPORTED:
      "The selected key establishment method does not provide forward secrecy.",

    CONDITIONAL:
      "The reported algorithms support forward secrecy, subject to the actual handshake mode and implementation.",

    UNKNOWN:
      "Available metadata is insufficient to establish forward secrecy.",

    NOT_APPLICABLE:
      "Forward secrecy assessment is not applicable.",
  };

  return {
    id: "forward-secrecy",

    title: "Forward Secrecy",

    category: "KEY_EXCHANGE",

    severity:
      status === "FAIL"
        ? "HIGH"
        : status === "WARNING"
          ? "LOW"
          : "INFO",

    status,

    observedValue:
      input.keyExchangeGroup ?? input.cipherSuite,

    description:
      descriptions[forwardSecrecy],

    recommendation:
      "Validate ephemeral key establishment and the actual handshake mode.",

    references: [
      references.tls13,
      references.tlsRecommendations,
    ],
  };

}


// ==========================================
// 7. Post-quantum readiness
// ==========================================

export function assessPQC(
  input: SecurityAssessmentInput
): PQCAssessment {

  const protocol = input.protocol
    ? findAlgorithm("PROTOCOL", input.protocol)
    : undefined;

  const cipher = input.cipherSuite
    ? findAlgorithm("CIPHER_SUITE", input.cipherSuite)
    : undefined;

  const group = input.keyExchangeGroup
    ? findAlgorithm(
        "KEY_EXCHANGE",
        input.keyExchangeGroup
      )
    : undefined;

  const signature = input.signatureScheme
    ? findAlgorithm(
        "SIGNATURE_SCHEME",
        input.signatureScheme
      )
    : undefined;

  let keyEstablishment: PQCReadiness = "UNKNOWN";

  let authentication: PQCReadiness = "UNKNOWN";

  let hndlExposure: HNDLExposure = "UNKNOWN";

  const validTLS13 =
    protocol?.id === "tls13" &&
    cipher?.id.startsWith("tls13-");

  const validTLS12 =
    protocol?.id === "tls12" &&
    cipher !== undefined &&
    !cipher.id.startsWith("tls13-");

  if (validTLS13) {

    if (group?.quantumClassification === "HYBRID_PQC") {
      keyEstablishment = "HYBRID";
    }

    if (group?.quantumClassification === "POST_QUANTUM") {
      keyEstablishment = "POST_QUANTUM";
    }

    if (group?.quantumClassification === "CLASSICAL") {
      keyEstablishment = "CLASSICAL_ONLY";
    }

  }

  if (
    validTLS12 &&
    cipher?.quantumClassification === "CLASSICAL" &&
    (
      !group ||
      group.quantumClassification === "CLASSICAL"
    )
  ) {
    keyEstablishment = "CLASSICAL_ONLY";
  }

  const incompatibleSignature =
    protocol?.id === "tls13" &&
    signature?.name.startsWith("rsa_pkcs1_");

  if (
    (validTLS13 || validTLS12) &&
    !incompatibleSignature
  ) {

    if (
      signature?.quantumClassification === "CLASSICAL"
    ) {
      authentication = "CLASSICAL_ONLY";
    }

    if (
      signature?.quantumClassification === "HYBRID_PQC"
    ) {
      authentication = "HYBRID";
    }

    if (
      signature?.quantumClassification === "POST_QUANTUM"
    ) {
      authentication = "POST_QUANTUM";
    }

  }

  if (keyEstablishment === "CLASSICAL_ONLY") {
    hndlExposure = "POTENTIAL_EXPOSURE";
  }

  if (keyEstablishment === "HYBRID") {
    hndlExposure = "MITIGATED_BY_HYBRID";
  }

  if (keyEstablishment === "POST_QUANTUM") {
    hndlExposure = "MITIGATED_BY_PQC";
  }

  const descriptions: Record<HNDLExposure, string> = {

    POTENTIAL_EXPOSURE:
      "Classical key establishment presents potential long-term confidentiality exposure to future quantum attacks.",

    MITIGATED_BY_HYBRID:
      "The reported hybrid key establishment is designed to mitigate HNDL exposure, subject to correct negotiation and implementation.",

    MITIGATED_BY_PQC:
      "The reported post-quantum key establishment is designed to mitigate HNDL exposure, subject to implementation assurance.",

    UNKNOWN:
      "Available metadata is insufficient to determine HNDL exposure.",
  };

  return {
    keyEstablishment,

    authentication,

    hndlExposure,

    description: descriptions[hndlExposure],

    recommendation:
      keyEstablishment === "CLASSICAL_ONLY"
        ? "Evaluate hybrid ML-KEM key establishment and prioritize long-lived confidential data."
        : keyEstablishment === "UNKNOWN"
          ? "Collect additional key establishment metadata."
          : "Validate interoperability, implementation security and PQC authentication readiness.",
  };

}


// ==========================================
// 8. PQC security findings
// ==========================================

function createPQCFindings(
  input: SecurityAssessmentInput,
  pqc: PQCAssessment
): SecurityFinding[] {

  function readinessStatus(
    readiness: PQCReadiness
  ): AssessmentStatus {

    if (readiness === "UNKNOWN") {
      return "UNKNOWN";
    }

    if (readiness === "CLASSICAL_ONLY") {
      return "WARNING";
    }

    return "PASS";

  }

  return [

    {
      id: "pqc-key-establishment",

      title: "PQC Key Establishment",

      category: "KEY_EXCHANGE",

      severity:
        pqc.keyEstablishment === "CLASSICAL_ONLY"
          ? "MEDIUM"
          : "INFO",

      status:
        readinessStatus(pqc.keyEstablishment),

      observedValue: input.keyExchangeGroup,

      description: pqc.description,

      recommendation: pqc.recommendation,

      references: [
        references.mlkem,
        references.hybridTLS,
      ],
    },

    {
      id: "pqc-authentication",

      title: "PQC Authentication",

      category: "SIGNATURE_SCHEME",

      severity:
        pqc.authentication === "CLASSICAL_ONLY"
          ? "MEDIUM"
          : "INFO",

      status:
        readinessStatus(pqc.authentication),

      observedValue: input.signatureScheme,

      description:
        `Reported authentication readiness: ${pqc.authentication}. Certificate chain readiness is assessed separately.`,

      recommendation:
        "Evaluate post-quantum signature support and certificate ecosystem compatibility.",

      references: [
        references.mldsa,
        references.tls13,
      ],
    },

  ];

}


// ==========================================
// 9. Assessment summary
// ==========================================

export function summarizeFindings(
  findings: SecurityFinding[]
): SecurityAssessmentSummary {

  return {
    totalFindings: findings.length,

    passed: findings.filter(
      f => f.status === "PASS"
    ).length,

    warnings: findings.filter(
      f => f.status === "WARNING"
    ).length,

    failed: findings.filter(
      f => f.status === "FAIL"
    ).length,

    unknown: findings.filter(
      f => f.status === "UNKNOWN"
    ).length,

    notApplicable: findings.filter(
      f => f.status === "NOT_APPLICABLE"
    ).length,

    critical: findings.filter(
      f => f.severity === "CRITICAL"
    ).length,

    high: findings.filter(
      f => f.severity === "HIGH"
    ).length,

    medium: findings.filter(
      f => f.severity === "MEDIUM"
    ).length,

    low: findings.filter(
      f => f.severity === "LOW"
    ).length,

    informational: findings.filter(
      f => f.severity === "INFO"
    ).length,
  };

}


// ==========================================
// 10. Overall assessment status
// ==========================================

function determineOverallStatus(
  summary: SecurityAssessmentSummary
): AssessmentStatus {

  if (summary.failed > 0) {
    return "FAIL";
  }

  if (summary.unknown > 0) {
    return "UNKNOWN";
  }

  if (summary.warnings > 0) {
    return "WARNING";
  }

  if (summary.passed > 0) {
    return "PASS";
  }

  return "UNKNOWN";

}


// ==========================================
// 11. Main security assessment engine
// ==========================================

export function assessSecurity(
  input: SecurityAssessmentInput
): SecurityAssessmentResult {

  const findings: SecurityFinding[] = [

    assessAlgorithm(
      "PROTOCOL",
      input.protocol,
      "TLS Protocol Security"
    ),

    assessAlgorithm(
      "CIPHER_SUITE",
      input.cipherSuite,
      "Cipher Suite Security"
    ),

    assessAlgorithm(
      "KEY_EXCHANGE",
      input.keyExchangeGroup,
      "Key Establishment Security"
    ),

    assessAlgorithm(
      "SIGNATURE_SCHEME",
      input.signatureScheme,
      "Authentication Signature Security"
    ),

    assessEncryption(input),

    ...assessCompatibility(input),

  ];

  const forwardSecrecy =
    assessForwardSecrecy(input);

  findings.push(
    createForwardSecrecyFinding(
      input,
      forwardSecrecy
    )
  );

  const pqc = assessPQC(input);

  findings.push(
    ...createPQCFindings(input, pqc)
  );

  const summary =
    summarizeFindings(findings);

  return {
    source: input.source,

    input: { ...input },

    findings,

    summary,

    pqc,

    forwardSecrecy,

    overallStatus:
      determineOverallStatus(summary),
  };

}


// ==========================================
// 12. Handshake scenario integration
// ==========================================

export function assessHandshakeSecurity(
  scenario: HandshakeScenario
): SecurityAssessmentResult {

  const metadata =
    extractSecurityMetadata(scenario);

  const result =
    assessSecurity(metadata);

  const negotiation =
    analyzeNegotiation(scenario);

  for (const parameter of negotiation.parameters) {

    if (parameter.status !== "MISMATCH") {
      continue;
    }

    const category: AlgorithmCategory =
      parameter.category === "ALPN"
        ? "PROTOCOL"
        : parameter.category;

    result.findings.push({
      id: `negotiation-mismatch-${parameter.id}`,

      title: `${parameter.name} Negotiation Mismatch`,

      category,

      severity: "HIGH",

      status: "FAIL",

      observedValue: parameter.selected,

      description:
        parameter.id.startsWith("hrr-")
          ? `HelloRetryRequest consistency check failed. ${parameter.explanation}`
          : "The reported selection was not present in the offered values.",

      recommendation:
        "Verify handshake metadata and investigate the negotiation mismatch.",

      references: [
        references.tls13,
        references.tls12,
      ],
    });

  }


  // Authentication compatibility

  const authenticationFindings =
    assessAuthenticationContext(scenario);

  // Protocol and key exchange consistency

  const consistencyFindings =
    assessHandshakeConsistency(scenario);

  // Context-aware forward secrecy

  const forwardSecrecyContext =
    assessForwardSecrecyContext(
      scenario,
      result.forwardSecrecy
    );

  // Context-aware PQC readiness

  const pqcContext =
    assessPQCContext(
      scenario,
      {
        keyExchange: result.pqc.keyEstablishment,
        authentication: result.pqc.authentication,
      }
    );

  // Replace superseded baseline findings

  const supersededIds = new Set([
    "forward-secrecy",
    "pqc-key-establishment",
    "pqc-authentication",
  ]);

  result.findings = result.findings.filter(
    finding => !supersededIds.has(finding.id)
  );

  // Update authoritative assessment values

  result.forwardSecrecy =
    forwardSecrecyContext.status;

  result.pqc = {

    keyEstablishment:
      pqcContext.keyExchange,

    authentication:
      pqcContext.authentication,

    hndlExposure:
      pqcContext.hndlExposure,

    description:
      pqcContext.description,

    recommendation:
      pqcContext.keyExchange === "UNKNOWN"
        ? "Resolve missing or inconsistent key establishment metadata."
        : pqcContext.keyExchange === "CLASSICAL_ONLY"
          ? "Evaluate hybrid ML-KEM key establishment and prioritize long-lived confidential data."
          : "Validate interoperability, implementation security and PQC authentication readiness.",

  };

  // Consolidate context findings

  result.findings.push(

    ...authenticationFindings,

    ...consistencyFindings,

    createForwardSecrecyContextFinding(
      scenario,
      forwardSecrecyContext
    ),

    ...createPQCContextFindings(
      scenario,
      pqcContext
    ),

  );

  result.summary =
    summarizeFindings(result.findings);

  result.overallStatus =
    determineOverallStatus(result.summary);

  return result;

}
