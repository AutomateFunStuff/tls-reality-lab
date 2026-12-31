import type {
  PQCAlgorithmFamily,
  PQCClassification,
} from "../types/pqcIntelligence";

import {
  findPQCAlgorithm,
  normalizePQCAlgorithmName,
} from "../data/pqcAlgorithms";


// ==========================================
// 1. Certificate Public Key Classification
// ==========================================

export interface PQCCertificateKeyResult {

  reportedAlgorithm: string | null;

  family: PQCAlgorithmFamily;

  classification: PQCClassification;

  parameterSet: string | null;

  keySize: number | null;

  recognized: boolean;

  limitations: string[];

}


// ==========================================
// 2. Unknown Result Factory
// ==========================================

function unknownKey(
  algorithm: string | null
): PQCCertificateKeyResult {

  return {

    reportedAlgorithm: algorithm,

    family: "UNKNOWN",

    classification: "UNKNOWN",

    parameterSet: null,

    keySize: null,

    recognized: false,

    limitations: [
      "Certificate authentication key metadata is missing or unsupported.",
    ],

  };

}


// ==========================================
// 3. Public Key Classification
// ==========================================

export function classifyCertificatePublicKey(
  algorithm: string | null
): PQCCertificateKeyResult {

  if (algorithm === null) {

    return unknownKey(algorithm);

  }

  const normalized =
    normalizePQCAlgorithmName(algorithm);

  if (!normalized) {

    return unknownKey(algorithm);

  }

  const limitations = [

    "Classification is based on reported metadata only.",

    "Algorithm recognition does not establish key strength or certificate validity.",

    "No certificate or cryptographic key material is processed.",

  ];


  // RSA certificate public keys

  const rsaMatch =
    /^rsa(?:\s+([1-9]\d{0,5}))?$/
      .exec(normalized);

  if (rsaMatch) {

    return {

      reportedAlgorithm: algorithm,

      family: "RSA",

      classification: "CLASSICAL",

      parameterSet: null,

      keySize: rsaMatch[1]
        ? Number(rsaMatch[1])
        : null,

      recognized: true,

      limitations,

    };

  }


  // Elliptic curve certificate public keys

  const curves: Record<string, string> = {

    "ecdsa p-256": "P-256",

    "ecdsa p-384": "P-384",

    "ecdsa p-521": "P-521",

    "elliptic curve p-256": "P-256",

    "elliptic curve p-384": "P-384",

    "elliptic curve p-521": "P-521",

  };

  if (Object.hasOwn(curves, normalized)) {

    return {

      reportedAlgorithm: algorithm,

      family: "ECDSA",

      classification: "CLASSICAL",

      parameterSet: curves[normalized],

      keySize: null,

      recognized: true,

      limitations,

    };

  }


  // Edwards curve certificate public keys

  if (
    normalized === "ed25519" ||
    normalized === "ed448"
  ) {

    return {

      reportedAlgorithm: algorithm,

      family: "EDDSA",

      classification: "CLASSICAL",

      parameterSet:
        normalized === "ed25519"
          ? "Ed25519"
          : "Ed448",

      keySize: null,

      recognized: true,

      limitations,

    };

  }


  // Post-quantum authentication public keys

  const definition = findPQCAlgorithm(
    normalized,
    "DIGITAL_SIGNATURE"
  );

  if (

    definition &&

    (
      definition.family === "ML_DSA" ||
      definition.family === "SLH_DSA"
    )

  ) {

    return {

      reportedAlgorithm: algorithm,

      family: definition.family,

      classification: "POST_QUANTUM",

      parameterSet: definition.name,

      keySize: null,

      recognized: true,

      limitations,

    };

  }

  return unknownKey(algorithm);

}


// ==========================================
// 4. Certificate Signature Classification
// ==========================================

export function classifyCertificateSignature(
  algorithm: string | null
): PQCClassification {

  if (algorithm === null) {

    return "UNKNOWN";

  }

  const normalized =
    normalizePQCAlgorithmName(algorithm);

  const classicalSignatures = [

    "sha256withrsaencryption",

    "sha384withrsaencryption",

    "sha512withrsaencryption",

    "ecdsa-with-sha256",

    "ecdsa-with-sha384",

    "ecdsa-with-sha512",

  ];

  if (
    classicalSignatures.includes(normalized)
  ) {

    return "CLASSICAL";

  }

  return findPQCAlgorithm(

    normalized,

    "DIGITAL_SIGNATURE"

  )?.classification ?? "UNKNOWN";

}
