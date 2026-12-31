
import type {
  CertificateScenario,
  CertificateFinding,
  CertificateStatus,
  CertificateSeverity,
  CertificateValidityResult,
  CertificateHostnameResult,
  CertificateAssessmentSummary,
  CertificateAssessmentResult,
} from "../types/certificate";

import {
  assessChainValidity,
  DEFAULT_EXPIRATION_WARNING_DAYS,
} from "./certificateAssessmentEngine";

import {
  assessCertificateHostname,
} from "./certificateHostnameEngine";

import {
  assessChainCryptography,
} from "./certificateCryptoEngine";

import {
  assessChainUsage,
} from "./certificateUsageEngine";

import {
  assessCertificateChain,
} from "./certificateChainEngine";

import {
  assessCertificatePQC,
  assessCertificatePQCFindings,
} from "./certificatePQCEngine";


// ==========================================
// Technical references
// ==========================================

const references = {

  validity: {
    title: "RFC 5280 - Certificate Validity",
    url: "https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5",
  },

  identity: {
    title: "RFC 9525 - Service Identity in TLS",
    url: "https://www.rfc-editor.org/rfc/rfc9525",
  },

};


// ==========================================
// Convert validity results into findings
// ==========================================

export function createValidityFinding(
  result: CertificateValidityResult
): CertificateFinding {

  let status: CertificateStatus = "UNKNOWN";

  let severity: CertificateSeverity =
    "INFORMATIONAL";

  let description =
    "Certificate validity could not be determined.";

  let recommendation =
    "Review the certificate validity timestamps.";


  switch (result.status) {

    case "VALID":

      status = "PASS";

      description =
        "The assessment time is within the certificate validity period.";

      recommendation =
        "Maintain certificate expiration monitoring.";

      break;


    case "EXPIRING_SOON":

      status = "WARNING";

      severity = "MEDIUM";

      description =
        "The certificate is approaching its expiration date.";

      recommendation =
        "Renew and deploy the replacement certificate before expiration.";

      break;


    case "EXPIRED":

      status = "FAIL";

      severity = "HIGH";

      description =
        "The certificate validity period has ended.";

      recommendation =
        "Replace the expired certificate and verify application connectivity.";

      break;


    case "NOT_YET_VALID":

      status = "FAIL";

      severity = "HIGH";

      description =
        "The assessment time precedes the certificate validity start date.";

      recommendation =
        "Check system time synchronization and certificate activation dates.";

      break;


    case "UNKNOWN":

      break;

  }


  return {

    id: `${result.certificateId}-validity`,

    certificateId: result.certificateId,

    category: "VALIDITY",

    title: "Certificate Validity Assessment",

    status,

    severity,

    observedValue:
      result.daysRemaining === null
        ? null
        : `${result.daysRemaining} days remaining`,

    description,

    recommendation,

    references: [
      references.validity,
    ],

  };

}


// ==========================================
// Convert hostname result into a finding
// ==========================================

export function createHostnameFinding(
  result: CertificateHostnameResult,
  certificateId: string | null
): CertificateFinding {

  let recommendation =
    "Review the expected service identity and certificate SAN entries.";

  if (result.status === "PASS") {

    recommendation =
      "Maintain SAN entries covering the intended service identities.";

  }

  else if (result.status === "FAIL") {

    recommendation =
      "Install a certificate containing the correct DNS Subject Alternative Name.";

  }

  else if (
    result.status === "NOT_APPLICABLE"
  ) {

    recommendation =
      "Apply the intended client certificate identity policy.";

  }


  return {

    id: "certificate-hostname",

    certificateId,

    category: "IDENTITY",

    title: "Certificate Hostname Assessment",

    status: result.status,

    severity:
      result.status === "FAIL"
        ? "HIGH"
        : "INFORMATIONAL",

    observedValue:
      result.matchedSAN ??
      result.hostname,

    description: result.description,

    recommendation,

    references: [
      references.identity,
    ],

  };

}


// ==========================================
// Summarize assessment findings
// ==========================================

export function summarizeCertificateFindings(
  findings: CertificateFinding[]
): CertificateAssessmentSummary {

  const summary: CertificateAssessmentSummary = {

    totalFindings: findings.length,

    passed: 0,

    warnings: 0,

    failed: 0,

    unknown: 0,

    notApplicable: 0,

    critical: 0,

    high: 0,

    medium: 0,

    low: 0,

    informational: 0,

  };


  for (const finding of findings) {

    switch (finding.status) {

      case "PASS":
        summary.passed++;
        break;

      case "WARNING":
        summary.warnings++;
        break;

      case "FAIL":
        summary.failed++;
        break;

      case "UNKNOWN":
        summary.unknown++;
        break;

      case "NOT_APPLICABLE":
        summary.notApplicable++;
        break;

    }


    switch (finding.severity) {

      case "CRITICAL":
        summary.critical++;
        break;

      case "HIGH":
        summary.high++;
        break;

      case "MEDIUM":
        summary.medium++;
        break;

      case "LOW":
        summary.low++;
        break;

      case "INFORMATIONAL":
        summary.informational++;
        break;

    }

  }

  return summary;

}


// ==========================================
// Determine overall assessment status
// ==========================================

export function determineCertificateStatus(
  summary: CertificateAssessmentSummary
): CertificateStatus {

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
// Unified Certificate Intelligence Engine
// ==========================================

export function assessCertificate(
  scenario: CertificateScenario,
  warningDays: number =
    DEFAULT_EXPIRATION_WARNING_DAYS
): CertificateAssessmentResult {


  // 1. Certificate validity

  const validity = assessChainValidity(
    scenario,
    warningDays
  );


  // 2. Hostname and SAN matching

  const hostname =
    assessCertificateHostname(scenario);


  // 3. Locate unique leaf certificate

  const leaves = scenario.chain.filter(
    certificate =>
      certificate.role === "LEAF"
  );

  const leafId =
    leaves.length === 1
      ? leaves[0].id
      : null;


  // 4. PQC authentication classification

  const pqc =
    assessCertificatePQC(scenario);


  // 5. Execute certificate chain checks

  const chainFindings =
    assessCertificateChain(scenario);


  // 6. Combine all assessment findings

  const findings: CertificateFinding[] = [

    ...validity.map(
      createValidityFinding
    ),

    createHostnameFinding(
      hostname,
      leafId
    ),

    ...assessChainCryptography(
      scenario.chain
    ),

    ...assessChainUsage(
      scenario
    ),

    ...chainFindings,

    ...assessCertificatePQCFindings(
      scenario
    ),

  ];


  // 7. Prevent duplicate finding identifiers
  // from causing ambiguous dashboard entries.

  const usedIds = new Set<string>();

  const uniqueFindings = findings.map(
    finding => {

      let id = finding.id;

      let suffix = 2;

      while (usedIds.has(id)) {

        id = `${finding.id}-${suffix}`;

        suffix++;

      }

      usedIds.add(id);

      return {

        ...finding,

        id,

      };

    }
  );


  // 8. Generate summary

  const summary =
    summarizeCertificateFindings(
      uniqueFindings
    );


  // 9. Determine overall status

  const overallStatus =
    determineCertificateStatus(
      summary
    );


  // 10. Return unified result

  return {

    scenarioId: scenario.id,

    source: scenario.source,

    assessmentTime:
      scenario.assessmentTime,

    overallStatus,

    trustStatus:
      scenario.trustStatus,

    hostname,

    validity,

    pqc,

    findings: uniqueFindings,

    summary,

  };

}
