
import type {
  CertificateMetadata,
  CertificateScenario,
  CertificateFinding,
  CertificateStatus,
  CertificatePurpose,
} from "../types/certificate";


// ==========================================
// Technical references
// ==========================================

const references = [

  {
    title: "RFC 5280 - X.509 Certificates",
    url: "https://www.rfc-editor.org/rfc/rfc5280",
  },

  {
    title: "RFC 8446 - TLS 1.3",
    url: "https://www.rfc-editor.org/rfc/rfc8446",
  },

];


// ==========================================
// Common finding factory
// ==========================================

function createFinding(
  certificate: CertificateMetadata,
  category: CertificateFinding["category"],
  title: string,
  status: CertificateStatus,
  observedValue: string | null,
  description: string,
  recommendation: string
): CertificateFinding {

  return {

    id: `${certificate.id}-${category.toLowerCase()}`,

    certificateId: certificate.id,

    category,

    title,

    status,

    severity:
      status === "FAIL"
        ? "HIGH"
        : status === "WARNING"
          ? "MEDIUM"
          : "INFORMATIONAL",

    observedValue,

    description,

    recommendation,

    references: [...references],

  };

}


// ==========================================
// Normalize extension identifiers
// ==========================================

function normalizeUsage(
  value: string
): string {

  return value.trim().toLowerCase();

}


// ==========================================
// Key Usage assessment
// ==========================================

export function assessKeyUsage(
  certificate: CertificateMetadata
): CertificateFinding {

  const usage = certificate.keyUsage;

  const observedValue =
    usage?.join(", ") ?? null;

  const isCA =
    certificate.role !== "LEAF";

  const requiredUsage =
    isCA
      ? "keyCertSign"
      : "digitalSignature";

  let status: CertificateStatus;

  let description: string;

  let recommendation: string;


  // Missing Key Usage extension

  if (usage === null) {

    status = "WARNING";

    description =
      "Key Usage metadata is absent or unavailable.";

    recommendation =
      `Confirm the intended certificate usage and explicitly configure ${requiredUsage} where required by policy.`;

  }


  // Required operation is missing

  else if (
    !usage.some(
      item =>
        normalizeUsage(item) ===
        normalizeUsage(requiredUsage)
    )
  ) {

    status = "FAIL";

    description =
      `The certificate does not permit the required ${requiredUsage} operation.`;

    recommendation =
      `Use a certificate containing the appropriate ${requiredUsage} Key Usage.`;

  }


  // End-entity certificate with CA usage

  else if (
    !isCA &&
    usage.some(
      item =>
        normalizeUsage(item) ===
        "keycertsign"
    )
  ) {

    status = "FAIL";

    description =
      "The end-entity certificate contains certificate signing usage.";

    recommendation =
      "Use a dedicated end-entity certificate without CA signing privileges.";

  }


  // Required operation is present

  else {

    status = "PASS";

    description =
      `The certificate permits the required ${requiredUsage} operation.`;

    recommendation =
      "Maintain Key Usage restrictions appropriate for the certificate role.";

  }


  return createFinding(

    certificate,

    "KEY_USAGE",

    "Certificate Key Usage",

    status,

    observedValue,

    description,

    recommendation

  );

}


// ==========================================
// Extended Key Usage assessment
// ==========================================

export function assessExtendedKeyUsage(
  certificate: CertificateMetadata,
  purpose: CertificatePurpose
): CertificateFinding {

  const usage =
    certificate.extendedKeyUsage;

  const observedValue =
    usage?.join(", ") ?? null;

  const requiredUsage =
    purpose === "SERVER_AUTH"
      ? "serverAuth"
      : "clientAuth";

  const requiredOID =
    purpose === "SERVER_AUTH"
      ? "1.3.6.1.5.5.7.3.1"
      : "1.3.6.1.5.5.7.3.2";

  let status: CertificateStatus;

  let description: string;

  let recommendation: string;


  // CA EKU restrictions need path analysis

  if (certificate.role !== "LEAF") {

    if (usage === null) {

      status = "NOT_APPLICABLE";

      description =
        "No CA Extended Key Usage metadata is reported.";

      recommendation =
        "Evaluate applicable CA restrictions during certificate path validation.";

    } else {

      status = "UNKNOWN";

      description =
        "CA Extended Key Usage restrictions require certificate path and application policy analysis.";

      recommendation =
        "Confirm that CA restrictions permit the intended authentication purpose.";

    }

  }


  // Missing end-entity EKU

  else if (usage === null) {

    status = "WARNING";

    description =
      "Extended Key Usage metadata is absent or unavailable.";

    recommendation =
      `Confirm application policy and explicitly include ${requiredUsage} where required.`;

  }


  // Explicit authentication purpose

  else if (
    usage.some(
      item =>
        normalizeUsage(item) ===
          normalizeUsage(requiredUsage) ||
        item.trim() === requiredOID
    )
  ) {

    status = "PASS";

    description =
      `The certificate explicitly permits ${requiredUsage}.`;

    recommendation =
      "Maintain the intended authentication purpose.";

  }


  // anyExtendedKeyUsage

  else if (
    usage.some(
      item =>
        normalizeUsage(item) ===
          "anyextendedkeyusage" ||
        item.trim() === "2.5.29.37.0"
    )
  ) {

    status = "WARNING";

    description =
      "The certificate permits general extended usage but does not explicitly identify the required authentication purpose.";

    recommendation =
      `Prefer a certificate explicitly containing ${requiredUsage}.`;

  }


  // Authentication purpose mismatch

  else {

    status = "FAIL";

    description =
      `The certificate does not contain the required ${requiredUsage} Extended Key Usage.`;

    recommendation =
      `Install a certificate intended for ${requiredUsage}.`;

  }


  return createFinding(

    certificate,

    "EXTENDED_KEY_USAGE",

    "Certificate Extended Key Usage",

    status,

    observedValue,

    description,

    recommendation

  );

}


// ==========================================
// Basic Constraints assessment
// ==========================================

export function assessBasicConstraints(
  certificate: CertificateMetadata
): CertificateFinding {

  const constraints =
    certificate.basicConstraints;

  const expectedCA =
    certificate.role !== "LEAF";

  const observedValue =
    constraints === null
      ? null
      : `CA=${constraints.isCA}; Path length=${constraints.pathLength ?? "Not specified"}`;

  let status: CertificateStatus;

  let description: string;

  let recommendation: string;


  // Missing constraints metadata

  if (constraints === null) {

    status = expectedCA
      ? "UNKNOWN"
      : "NOT_APPLICABLE";

    description = expectedCA
      ? "CA Basic Constraints metadata is unavailable."
      : "No Basic Constraints metadata is reported for the end-entity certificate.";

    recommendation =
      "Confirm certificate role and applicable Basic Constraints requirements.";

  }


  // Invalid path length

  else if (
    constraints.pathLength !== null &&
    (
      !Number.isInteger(constraints.pathLength) ||
      constraints.pathLength < 0 ||
      !constraints.isCA
    )
  ) {

    status = "FAIL";

    description =
      "The certificate contains invalid path length metadata.";

    recommendation =
      "Correct the Basic Constraints extension.";

  }


  // Incorrect certificate role

  else if (
    constraints.isCA !== expectedCA
  ) {

    status = "FAIL";

    description = expectedCA
      ? "A certificate represented as a CA is not marked as a CA."
      : "An end-entity certificate is marked as a CA, contrary to the configured policy.";

    recommendation =
      "Use a certificate with Basic Constraints appropriate for its intended role.";

  }


  // Valid role metadata

  else {

    status = "PASS";

    description =
      "Basic Constraints metadata is consistent with the certificate role.";

    recommendation =
      "Maintain the appropriate CA and end-entity certificate separation.";

  }


  return createFinding(

    certificate,

    "BASIC_CONSTRAINTS",

    "Certificate Basic Constraints",

    status,

    observedValue,

    description,

    recommendation

  );

}


// ==========================================
// Combined certificate usage assessment
// ==========================================

export function assessCertificateUsage(
  certificate: CertificateMetadata,
  purpose: CertificatePurpose
): CertificateFinding[] {

  return [

    assessKeyUsage(certificate),

    assessExtendedKeyUsage(
      certificate,
      purpose
    ),

    assessBasicConstraints(certificate),

  ];

}


// ==========================================
// Assess usage throughout the chain
// ==========================================

export function assessChainUsage(
  scenario: CertificateScenario
): CertificateFinding[] {

  return scenario.chain.flatMap(
    certificate =>
      assessCertificateUsage(
        certificate,
        scenario.purpose
      )
  );

}
