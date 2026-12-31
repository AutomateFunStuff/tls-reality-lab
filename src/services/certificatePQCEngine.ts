
import type {
  CertificateScenario,
  CertificateMetadata,
  CertificatePQCStatus,
  CertificatePQCResult,
  CertificateFinding,
  CertificateStatus,
} from "../types/certificate";

import {
  classifyPublicKeyPQC,
  classifySignaturePQC,
} from "./certificateCryptoEngine";

import {
  assessChainStructure,
  assessIssuerConsistency,
} from "./certificateChainEngine";


// ==========================================
// Technical references
// ==========================================

const references = [

  {
    title: "NIST FIPS 204 - ML-DSA",
    url: "https://csrc.nist.gov/pubs/fips/204/final",
  },

  {
    title: "NIST FIPS 205 - SLH-DSA",
    url: "https://csrc.nist.gov/pubs/fips/205/final",
  },

  {
    title: "RFC 8446 - TLS 1.3",
    url: "https://www.rfc-editor.org/rfc/rfc8446",
  },

];


// ==========================================
// Recognized handshake signature schemes
// ==========================================

const classicalSchemes = new Map<string, string>([

  ["rsa_pss_rsae_sha256", "RSA"],
  ["rsa_pss_rsae_sha384", "RSA"],
  ["rsa_pss_rsae_sha512", "RSA"],

  ["rsa_pss_pss_sha256", "RSA"],
  ["rsa_pss_pss_sha384", "RSA"],
  ["rsa_pss_pss_sha512", "RSA"],

  ["ecdsa_secp256r1_sha256", "ECDSA"],
  ["ecdsa_secp384r1_sha384", "ECDSA"],
  ["ecdsa_secp521r1_sha512", "ECDSA"],

  ["ed25519", "ED25519"],
  ["ed448", "ED448"],

]);

const pqcSchemes = new Map<string, string>([

  ["mldsa44", "ML-DSA-44"],
  ["mldsa65", "ML-DSA-65"],
  ["mldsa87", "ML-DSA-87"],

  ["ml-dsa-44", "ML-DSA-44"],
  ["ml-dsa-65", "ML-DSA-65"],
  ["ml-dsa-87", "ML-DSA-87"],

]);


// ==========================================
// Locate a unique leaf certificate
// ==========================================

function getLeafCertificate(
  scenario: CertificateScenario
): CertificateMetadata | undefined {

  const leaves = scenario.chain.filter(
    certificate =>
      certificate.role === "LEAF"
  );

  return leaves.length === 1
    ? leaves[0]
    : undefined;

}


// ==========================================
// Classify handshake authentication
// ==========================================

export function classifyHandshakeAuthentication(
  scenario: CertificateScenario
): CertificatePQCStatus {

  const leaf = getLeafCertificate(scenario);

  const scheme =
    scenario.handshakeSignatureScheme
      ?.trim()
      .toLowerCase();

  if (!leaf || !scheme) {
    return "UNKNOWN";
  }

  const classicalAlgorithm =
    classicalSchemes.get(scheme);

  const pqcAlgorithm =
    pqcSchemes.get(scheme);


  // Classical authentication

  if (classicalAlgorithm) {

    return leaf.publicKey.algorithm ===
      classicalAlgorithm
        ? "CLASSICAL_ONLY"
        : "UNKNOWN";

  }


  // Post-quantum authentication

  if (pqcAlgorithm) {

    if (
      leaf.publicKey.algorithm !== pqcAlgorithm ||
      leaf.publicKey.parameterSet !== pqcAlgorithm
    ) {

      return "UNKNOWN";

    }

    return "POST_QUANTUM";

  }


  // Unknown or unsupported signature scheme

  return "UNKNOWN";

}


// ==========================================
// Classify supplied certificate chain
// ==========================================

export function classifyChainAuthentication(
  chain: CertificateMetadata[]
): CertificatePQCStatus {

  if (chain.length === 0) {
    return "UNKNOWN";
  }


  // Require a complete linear chain model.

  if (
    assessChainStructure(chain).status !== "PASS"
  ) {

    return "UNKNOWN";

  }


  // Do not classify inconsistent relationships
  // as complete post-quantum authentication.

  const relationships =
    assessIssuerConsistency(chain);

  if (
    relationships.some(
      finding => finding.status !== "PASS"
    )
  ) {

    return "UNKNOWN";

  }


  // Assess every supplied public key.
  // Exclude the root's own signature because
  // it does not establish trust in the anchor.

  const classifications: CertificatePQCStatus[] = [];

  for (const certificate of chain) {

    classifications.push(
      classifyPublicKeyPQC(certificate)
    );

    if (certificate.role !== "ROOT") {

      classifications.push(
        classifySignaturePQC(
          certificate.signatureAlgorithm
        )
      );

    }

  }


  // Unknown metadata prevents a conclusive
  // classification.

  if (
    classifications.includes("UNKNOWN")
  ) {

    return "UNKNOWN";

  }


  // Entirely post-quantum algorithms

  if (
    classifications.every(
      status => status === "POST_QUANTUM"
    )
  ) {

    return "POST_QUANTUM";

  }


  // Entirely classical algorithms

  if (
    classifications.every(
      status => status === "CLASSICAL_ONLY"
    )
  ) {

    return "CLASSICAL_ONLY";

  }


  // The current data model does not contain
  // a dedicated MIXED status.
  //
  // Mixed classical and PQC certificates
  // must not be described as hybrid signatures.

  return "UNKNOWN";

}


// ==========================================
// Combined PQC certificate assessment
// ==========================================

export function assessCertificatePQC(
  scenario: CertificateScenario
): CertificatePQCResult {

  const leaf =
    getLeafCertificate(scenario);

  const leafPublicKey = leaf
    ? classifyPublicKeyPQC(leaf)
    : "UNKNOWN";

  const leafSignature = leaf
    ? classifySignaturePQC(
        leaf.signatureAlgorithm
      )
    : "UNKNOWN";

  const chainAuthentication =
    classifyChainAuthentication(
      scenario.chain
    );

  const handshakeAuthentication =
    classifyHandshakeAuthentication(
      scenario
    );

  const classifications = [

    leafPublicKey,

    leafSignature,

    chainAuthentication,

    handshakeAuthentication,

  ];

  let description =
    "Post-quantum certificate authentication readiness cannot be conclusively determined from the supplied metadata.";

  let recommendation =
    "Review the complete certificate chain and negotiated handshake signature scheme.";


  // All four components report PQC algorithms.

  if (
    classifications.every(
      status => status === "POST_QUANTUM"
    )
  ) {

    description =
      "All assessed authentication components report post-quantum algorithms. This does not establish cryptographic validity or certificate trust.";

    recommendation =
      "Confirm certificate validation, implementation compatibility and applicable security policy.";

  }


  // At least one component is classical.

  else if (
    classifications.includes("CLASSICAL_ONLY")
  ) {

    description =
      "One or more authentication components rely on classical cryptographic algorithms.";

    recommendation =
      "Plan post-quantum migration across certificate issuance, trust anchors and TLS handshake authentication.";

  }


  // PQC certificates without confirmed
  // handshake authentication.

  else if (
    leafPublicKey === "POST_QUANTUM" &&
    leafSignature === "POST_QUANTUM" &&
    chainAuthentication === "POST_QUANTUM"
  ) {

    description =
      "The supplied certificate chain reports post-quantum algorithms, but handshake authentication remains unconfirmed.";

    recommendation =
      "Confirm that the TLS implementation negotiates a compatible post-quantum signature scheme.";

  }


  return {

    leafPublicKey,

    leafSignature,

    chainAuthentication,

    handshakeAuthentication,

    description,

    recommendation,

  };

}


// ==========================================
// Create individual PQC findings
// ==========================================

function createPQCFinding(
  id: string,
  title: string,
  classification: CertificatePQCStatus,
  certificateId: string | null
): CertificateFinding {

  let status: CertificateStatus = "UNKNOWN";

  let description =
    "The algorithm classification is incomplete, mixed or unsupported.";

  let recommendation =
    "Review the complete authentication metadata.";


  if (classification === "POST_QUANTUM") {

    status = "PASS";

    description =
      "The supplied metadata reports post-quantum algorithms.";

    recommendation =
      "Confirm implementation compatibility and cryptographic validation.";

  }

  else if (
    classification === "CLASSICAL_ONLY"
  ) {

    status = "WARNING";

    description =
      "The authentication component uses classical cryptographic algorithms.";

    recommendation =
      "Include this component in the post-quantum migration plan.";

  }


  return {

    id,

    certificateId,

    category: "PQC",

    title,

    status,

    severity:
      status === "WARNING"
        ? "MEDIUM"
        : "INFORMATIONAL",

    observedValue: classification,

    description,

    recommendation,

    references: [...references],

  };

}


// ==========================================
// Combined PQC findings
// ==========================================

export function assessCertificatePQCFindings(
  scenario: CertificateScenario
): CertificateFinding[] {

  const result =
    assessCertificatePQC(scenario);

  const leafId =
    getLeafCertificate(scenario)?.id ?? null;

  return [

    createPQCFinding(
      "pqc-leaf-public-key",
      "Leaf Public Key PQC Readiness",
      result.leafPublicKey,
      leafId
    ),

    createPQCFinding(
      "pqc-leaf-signature",
      "Certificate Signature PQC Readiness",
      result.leafSignature,
      leafId
    ),

    createPQCFinding(
      "pqc-chain-authentication",
      "Certificate Chain PQC Readiness",
      result.chainAuthentication,
      null
    ),

    createPQCFinding(
      "pqc-handshake-authentication",
      "TLS Handshake Authentication PQC Readiness",
      result.handshakeAuthentication,
      leafId
    ),

  ];

}
