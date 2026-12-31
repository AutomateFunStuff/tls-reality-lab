
import type {
  CertificateMetadata,
  CertificateFinding,
  CertificateStatus,
  CertificatePQCStatus,
} from "../types/certificate";


// ==========================================
// Technical references
// ==========================================

const references = {

  keyManagement: {
    title: "NIST SP 800-57 Part 1 Rev. 5",
    url: "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final",
  },

  tlsRecommendations: {
    title: "RFC 9325 - TLS Recommendations",
    url: "https://www.rfc-editor.org/rfc/rfc9325",
  },

  certificates: {
    title: "RFC 5280 - X.509 Certificates",
    url: "https://www.rfc-editor.org/rfc/rfc5280",
  },

  mlDsa: {
    title: "NIST FIPS 204 - ML-DSA",
    url: "https://csrc.nist.gov/pubs/fips/204/final",
  },

  slhDsa: {
    title: "NIST FIPS 205 - SLH-DSA",
    url: "https://csrc.nist.gov/pubs/fips/205/final",
  },

};


// ==========================================
// Supported algorithm identifiers
// ==========================================

const classicalPublicKeys = new Set([
  "RSA",
  "ECDSA",
  "ED25519",
  "ED448",
]);

const pqcPublicKeys = new Set([
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
  "SLH-DSA",
]);

const modernSignatures = new Set([
  "sha256withrsaencryption",
  "sha384withrsaencryption",
  "sha512withrsaencryption",
  "ecdsa-with-sha256",
  "ecdsa-with-sha384",
  "ecdsa-with-sha512",
  "ed25519",
  "ed448",
]);

const deprecatedSignatures = new Set([
  "sha1withrsaencryption",
  "ecdsa-with-sha1",
  "md5withrsaencryption",
  "md2withrsaencryption",
]);

const pqcSignatures = new Set([
  "ml-dsa-44",
  "ml-dsa-65",
  "ml-dsa-87",
]);


// ==========================================
// Public key quantum classification
// ==========================================

export function classifyPublicKeyPQC(
  certificate: CertificateMetadata
): CertificatePQCStatus {

  const algorithm =
    certificate.publicKey.algorithm;

  if (classicalPublicKeys.has(algorithm)) {
    return "CLASSICAL_ONLY";
  }

  if (pqcPublicKeys.has(algorithm)) {
    return "POST_QUANTUM";
  }

  return "UNKNOWN";

}


// ==========================================
// Certificate signature quantum classification
// ==========================================

export function classifySignaturePQC(
  signatureAlgorithm: string
): CertificatePQCStatus {

  const algorithm =
    signatureAlgorithm.trim().toLowerCase();

  if (pqcSignatures.has(algorithm)) {
    return "POST_QUANTUM";
  }

  if (
    modernSignatures.has(algorithm) ||
    deprecatedSignatures.has(algorithm) ||
    algorithm === "rsassapss"
  ) {
    return "CLASSICAL_ONLY";
  }

  return "UNKNOWN";

}


// ==========================================
// Finding severity
// ==========================================

function getSeverity(
  status: CertificateStatus
): CertificateFinding["severity"] {

  switch (status) {

    case "FAIL":
      return "HIGH";

    case "WARNING":
      return "MEDIUM";

    default:
      return "INFORMATIONAL";

  }

}


// ==========================================
// Public key assessment
// ==========================================

export function assessCertificatePublicKey(
  certificate: CertificateMetadata
): CertificateFinding {

  const key = certificate.publicKey;

  let status: CertificateStatus = "UNKNOWN";

  let description =
    "The public key algorithm or its parameters are not recognized.";

  let recommendation =
    "Review the certificate public key metadata.";


  // RSA assessment

  if (key.algorithm === "RSA") {

    if (
      key.sizeBits === null ||
      !Number.isInteger(key.sizeBits) ||
      key.sizeBits <= 0
    ) {

      description =
        "Valid RSA public key size metadata is unavailable.";

    } else if (key.sizeBits < 2048) {

      status = "FAIL";

      description =
        "The RSA public key is below the configured minimum of 2048 bits.";

      recommendation =
        "Replace the certificate with RSA 2048 or stronger, or an approved alternative.";

    } else {

      status = "PASS";

      description =
        "The RSA public key meets the configured minimum strength policy.";

      recommendation =
        "Maintain an approved RSA key size and plan future PQC migration.";

    }

  }


  // ECDSA assessment

  else if (key.algorithm === "ECDSA") {

    const approvedCurves: Record<string, number> = {

      secp256r1: 256,
      prime256v1: 256,
      "p-256": 256,

      secp384r1: 384,
      "p-384": 384,

      secp521r1: 521,
      "p-521": 521,

    };

    const curve =
      key.curve?.trim().toLowerCase();

    const expectedBits =
      curve && Object.hasOwn(approvedCurves, curve)
        ? approvedCurves[curve]
        : undefined;

    if (!expectedBits) {

      description =
        "The elliptic curve is missing or outside the supported curve policy.";

    } else if (
      key.sizeBits !== null &&
      key.sizeBits !== expectedBits
    ) {

      description =
        "The reported curve and public key size are inconsistent.";

    } else {

      status = "PASS";

      description =
        "The certificate uses an approved elliptic curve.";

      recommendation =
        "Maintain an approved curve and plan future PQC migration.";

    }

  }


  // Edwards-curve signature algorithms

  else if (
    key.algorithm === "ED25519" ||
    key.algorithm === "ED448"
  ) {

    status = "PASS";

    description =
      "The reported EdDSA public key algorithm meets the baseline algorithm policy.";

    recommendation =
      "Confirm compatibility with the target TLS implementation.";

  }


  // ML-DSA assessment

  else if (
    key.algorithm === "ML-DSA-44" ||
    key.algorithm === "ML-DSA-65" ||
    key.algorithm === "ML-DSA-87"
  ) {

    if (key.parameterSet !== key.algorithm) {

      description =
        "The ML-DSA parameter set is missing or inconsistent.";

    } else {

      status = "PASS";

      description =
        "The certificate reports a recognized ML-DSA parameter set.";

      recommendation =
        "Confirm certificate profile and TLS implementation compatibility.";

    }

  }


  // SLH-DSA assessment

  else if (key.algorithm === "SLH-DSA") {

    description =
      "SLH-DSA is a post-quantum signature family, but its parameter set is not yet assessed.";

    recommendation =
      "Review the exact SLH-DSA parameter set and applicable policy.";

  }


  const observedValue = [

    key.algorithm,

    key.sizeBits !== null
      ? `${key.sizeBits} bits`
      : null,

    key.curve,

    key.parameterSet !== key.algorithm
      ? key.parameterSet
      : null,

  ].filter(Boolean).join(" / ");


  return {

    id: `${certificate.id}-public-key`,

    certificateId: certificate.id,

    category: "PUBLIC_KEY",

    title: "Certificate Public Key Assessment",

    status,

    severity: getSeverity(status),

    observedValue,

    description,

    recommendation,

    references: [

      references.keyManagement,

      references.tlsRecommendations,

      ...(key.algorithm.startsWith("ML-DSA")
        ? [references.mlDsa]
        : []),

      ...(key.algorithm === "SLH-DSA"
        ? [references.slhDsa]
        : []),

    ],

  };

}


// ==========================================
// Certificate signature assessment
// ==========================================

export function assessCertificateSignature(
  certificate: CertificateMetadata
): CertificateFinding {

  const algorithm =
    certificate.signatureAlgorithm
      .trim()
      .toLowerCase();

  let status: CertificateStatus = "UNKNOWN";

  let description =
    "The certificate signature algorithm is not recognized.";

  let recommendation =
    "Review the complete certificate signature algorithm metadata.";


  // Deprecated signatures

  if (deprecatedSignatures.has(algorithm)) {

    status = "FAIL";

    description =
      "The certificate uses a deprecated signature algorithm.";

    recommendation =
      "Replace the certificate with one signed using an approved modern signature algorithm.";

  }


  // Modern classical signatures

  else if (modernSignatures.has(algorithm)) {

    status = "PASS";

    description =
      "The certificate signature algorithm meets the baseline classical security policy.";

    recommendation =
      "Maintain approved signature algorithms and plan PQC migration.";

  }


  // RSA-PSS requires parameter inspection

  else if (algorithm === "rsassapss") {

    description =
      "RSA-PSS is recognized, but its hash, mask generation and salt parameters are unavailable.";

    recommendation =
      "Inspect the complete RSA-PSS signature parameters before assigning a passing assessment.";

  }


  // Post-quantum signatures

  else if (pqcSignatures.has(algorithm)) {

    status = "PASS";

    description =
      "The certificate reports a recognized ML-DSA signature algorithm.";

    recommendation =
      "Confirm certificate chain validation and implementation compatibility.";

  }


  return {

    id: `${certificate.id}-signature`,

    certificateId: certificate.id,

    category: "SIGNATURE",

    title: "Certificate Signature Assessment",

    status,

    severity: getSeverity(status),

    observedValue:
      certificate.signatureAlgorithm,

    description,

    recommendation,

    references: [

      references.certificates,

      references.tlsRecommendations,

      ...(pqcSignatures.has(algorithm)
        ? [references.mlDsa]
        : []),

    ],

  };

}


// ==========================================
// Assess public key and signature metadata
// for every certificate in the chain
// ==========================================

export function assessChainCryptography(
  chain: CertificateMetadata[]
): CertificateFinding[] {

  return chain.flatMap(certificate => [

    assessCertificatePublicKey(certificate),

    assessCertificateSignature(certificate),

  ]);

}
