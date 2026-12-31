
import type {
  CertificateMetadata,
  CertificateScenario,
  CertificateFinding,
  CertificateStatus,
} from "../types/certificate";


// ==========================================
// Technical references
// ==========================================

const references = [

  {
    title: "RFC 5280 - X.509 Certificate Path Validation",
    url: "https://www.rfc-editor.org/rfc/rfc5280",
  },

  {
    title: "RFC 6960 - Online Certificate Status Protocol",
    url: "https://www.rfc-editor.org/rfc/rfc6960",
  },

];


// ==========================================
// Finding factory
// ==========================================

function createFinding(
  id: string,
  category: CertificateFinding["category"],
  title: string,
  status: CertificateStatus,
  description: string,
  recommendation: string,
  certificateId: string | null = null,
  observedValue: string | null = null
): CertificateFinding {

  return {

    id,

    certificateId,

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
// Certificate chain structure
// ==========================================

export function assessChainStructure(
  chain: CertificateMetadata[]
): CertificateFinding {

  const leafCount = chain.filter(
    certificate =>
      certificate.role === "LEAF"
  ).length;

  const rootCount = chain.filter(
    certificate =>
      certificate.role === "ROOT"
  ).length;

  const uniqueIds = new Set(
    chain.map(certificate => certificate.id)
  );

  let status: CertificateStatus = "PASS";

  let description =
    "The supplied certificate metadata follows the expected leaf-to-root ordering.";


  if (chain.length === 0) {

    status = "UNKNOWN";

    description =
      "No certificate chain metadata is available.";

  }

  else if (leafCount !== 1) {

    status = "FAIL";

    description =
      "The supplied chain must contain exactly one leaf certificate.";

  }

  else if (uniqueIds.size !== chain.length) {

    status = "FAIL";

    description =
      "Duplicate certificate metadata identifiers were detected.";

  }

  else if (rootCount > 1) {

    status = "FAIL";

    description =
      "Multiple root certificates were found in the supplied linear chain.";

  }

  else if (chain[0].role !== "LEAF") {

    status = "FAIL";

    description =
      "The first certificate must be the leaf certificate.";

  }

  else if (
    rootCount === 1 &&
    chain[chain.length - 1].role !== "ROOT"
  ) {

    status = "FAIL";

    description =
      "The root certificate must appear at the end of the supplied chain.";

  }

  else if (rootCount === 0) {

    status = "UNKNOWN";

    description =
      "No local trust anchor is represented in the supplied metadata. Servers are not required to transmit root certificates.";

  }


  return createFinding(

    "chain-structure",

    "CHAIN",

    "Certificate Chain Structure",

    status,

    description,

    "Inspect the supplied certificate ordering and locally configured trust anchors.",

    null,

    `${chain.length} certificate(s)`

  );

}


// ==========================================
// Issuer and subject consistency
// ==========================================

export function assessIssuerConsistency(
  chain: CertificateMetadata[]
): CertificateFinding[] {

  const findings: CertificateFinding[] = [];


  for (
    let index = 0;
    index < chain.length - 1;
    index++
  ) {

    const child = chain[index];

    const parent = chain[index + 1];

    const issuer =
      child.issuer.distinguishedName;

    const subject =
      parent.subject.distinguishedName;

    let status: CertificateStatus;

    let description: string;


    if (!issuer || !subject) {

      status = "UNKNOWN";

      description =
        "Issuer or parent subject metadata is unavailable.";

    }

    else if (issuer !== subject) {

      status = "FAIL";

      description =
        "The child issuer and parent subject metadata do not match. The supplied chain may be incomplete, incorrectly ordered or differently encoded.";

    }

    else {

      status = "PASS";

      description =
        "The child issuer and parent subject metadata match exactly. This does not verify the certificate signature.";

    }


    findings.push(

      createFinding(

        `issuer-consistency-${index}`,

        "CHAIN",

        "Issuer and Parent Subject Consistency",

        status,

        description,

        "Confirm the issuing certificate and validate the actual certification path.",

        child.id,

        `${issuer} -> ${subject}`

      )

    );

  }

  return findings;

}


// ==========================================
// Parent CA authorization
// ==========================================

export function assessParentAuthorization(
  chain: CertificateMetadata[]
): CertificateFinding[] {

  return chain.slice(1).map(

    (certificate, index) => {

      const constraints =
        certificate.basicConstraints;

      let status: CertificateStatus;

      let description: string;


      if (constraints === null) {

        status = "UNKNOWN";

        description =
          "Parent CA Basic Constraints metadata is unavailable.";

      }

      else if (!constraints.isCA) {

        status = "FAIL";

        description =
          "The parent certificate is not marked as a CA under the configured policy.";

      }

      else if (
        certificate.keyUsage === null
      ) {

        status = "UNKNOWN";

        description =
          "Parent CA Key Usage metadata is unavailable.";

      }

      else if (
        !certificate.keyUsage.some(
          usage =>
            usage.trim().toLowerCase() ===
            "keycertsign"
        )
      ) {

        status = "FAIL";

        description =
          "The parent certificate does not contain the required certificate signing usage.";

      }

      else {

        status = "PASS";

        description =
          "The parent metadata contains CA authorization and certificate signing usage.";

      }


      return createFinding(

        `parent-authorization-${index}`,

        "CHAIN",

        "Parent CA Authorization",

        status,

        description,

        "Confirm that issuing certificates satisfy the applicable CA policy.",

        certificate.id,

        certificate.subject.commonName

      );

    }

  );

}


// ==========================================
// CA path length assessment
// ==========================================

export function assessPathLength(
  chain: CertificateMetadata[]
): CertificateFinding[] {

  const findings: CertificateFinding[] = [];


  for (
    let index = 0;
    index < chain.length;
    index++
  ) {

    const certificate = chain[index];

    if (certificate.role === "LEAF") {
      continue;
    }

    const constraints =
      certificate.basicConstraints;

    let status: CertificateStatus;

    let description: string;

    let observedValue: string | null = null;


    if (
      constraints === null ||
      !constraints.isCA
    ) {

      status = "UNKNOWN";

      description =
        "Valid CA Basic Constraints metadata is required for path length assessment.";

    }

    else if (
      constraints.pathLength === null
    ) {

      status = "NOT_APPLICABLE";

      description =
        "No explicit path length restriction is reported.";

    }

    else if (
      !Number.isInteger(
        constraints.pathLength
      ) ||
      constraints.pathLength < 0
    ) {

      status = "FAIL";

      description =
        "The reported path length constraint is invalid.";

    }

    else {

      const subordinateCAs = chain
        .slice(0, index)
        .filter(
          item =>
            item.role === "INTERMEDIATE"
        );

      const knownNonSelfIssued =
        subordinateCAs.filter(
          item => item.selfIssued === false
        ).length;

      const unknownSelfIssued =
        subordinateCAs.filter(
          item => item.selfIssued === null
        ).length;

      const maximumPossible =
        knownNonSelfIssued +
        unknownSelfIssued;

      observedValue =
        `Limit: ${constraints.pathLength}; Known subordinate CAs: ${knownNonSelfIssued}; Unknown: ${unknownSelfIssued}`;


      if (
        knownNonSelfIssued >
        constraints.pathLength
      ) {

        status = "FAIL";

        description =
          "The number of subordinate non-self-issued intermediate CAs exceeds the reported path length constraint.";

      }

      else if (
        maximumPossible >
        constraints.pathLength
      ) {

        status = "UNKNOWN";

        description =
          "Incomplete self-issued metadata prevents a conclusive path length assessment.";

      }

      else {

        status = "PASS";

        description =
          "The supplied subordinate CA metadata satisfies the reported path length restriction.";

      }

    }


    findings.push(

      createFinding(

        `path-length-${index}`,

        "BASIC_CONSTRAINTS",

        "CA Path Length Assessment",

        status,

        description,

        "Review the CA hierarchy and configured path length restrictions.",

        certificate.id,

        observedValue

      )

    );

  }

  return findings;

}


// ==========================================
// Reported trust assessment
// ==========================================

export function assessCertificateTrust(
  scenario: CertificateScenario
): CertificateFinding {

  let status: CertificateStatus = "UNKNOWN";

  let description =
    "Certificate trust has not been established.";


  switch (scenario.trustStatus) {

    case "VERIFIED":

      if (scenario.source === "OBSERVED") {

        status = "PASS";

        description =
          "An external validation context reports successful certificate trust verification.";

      } else {

        description =
          "Simulated metadata cannot establish actual certificate trust.";

      }

      break;


    case "UNTRUSTED":

      status = "FAIL";

      description =
        "The supplied validation context reports an untrusted certificate chain.";

      break;


    case "ASSUMED":

      description =
        "Certificate trust is assumed for educational simulation and has not been independently verified.";

      break;


    case "UNKNOWN":

      description =
        "No certificate trust verification result is available.";

      break;

  }


  return createFinding(

    "certificate-trust",

    "TRUST",

    "Reported Certificate Trust",

    status,

    description,

    "Validate the certification path using the intended application's trusted certificate authorities.",

    null,

    scenario.trustStatus

  );

}


// ==========================================
// Reported revocation assessment
// ==========================================

export function assessCertificateRevocation(
  certificate: CertificateMetadata
): CertificateFinding {

  let status: CertificateStatus = "UNKNOWN";

  let description =
    "Certificate revocation status is unavailable.";


  switch (certificate.revocationStatus) {

    case "GOOD":

      status = "PASS";

      description =
        "The supplied metadata reports a good revocation status. No live revocation check was performed.";

      break;


    case "REVOKED":

      status = "FAIL";

      description =
        "The supplied metadata reports that the certificate has been revoked.";

      break;


    case "NOT_CHECKED":

      description =
        "Certificate revocation has not been checked.";

      break;


    case "UNKNOWN":

      description =
        "Certificate revocation status could not be determined.";

      break;

  }


  return createFinding(

    `${certificate.id}-revocation`,

    "REVOCATION",

    "Reported Certificate Revocation",

    status,

    description,

    "Use an appropriate trusted revocation checking mechanism and application policy.",

    certificate.id,

    certificate.revocationStatus

  );

}


// ==========================================
// Combined chain assessment
// ==========================================

export function assessCertificateChain(
  scenario: CertificateScenario
): CertificateFinding[] {

  const structure =
    assessChainStructure(scenario.chain);

  const findings: CertificateFinding[] = [

    structure,

    assessCertificateTrust(scenario),

  ];


  // Avoid interpreting an invalid chain
  // as a valid certification path.

  if (structure.status !== "FAIL") {

    findings.push(

      ...assessIssuerConsistency(
        scenario.chain
      ),

      ...assessParentAuthorization(
        scenario.chain
      ),

      ...assessPathLength(
        scenario.chain
      )

    );

  }


  findings.push(

    ...scenario.chain.map(
      certificate =>
        assessCertificateRevocation(
          certificate
        )
    )

  );


  return findings;

}
