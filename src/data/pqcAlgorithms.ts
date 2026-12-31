import type {
  PQCAlgorithmDefinition,
  PQCAlgorithmFamily,
  PQCAlgorithmPurpose,
  PQCClassification,
  PQCReference,
  PQCTLSBinding,
} from "../types/pqcIntelligence";


// ==========================================
// 1. Standards References
// ==========================================

const fips203: PQCReference = {
  title: "NIST FIPS 203 - ML-KEM",
  url: "https://csrc.nist.gov/pubs/fips/203/final",
};

const fips204: PQCReference = {
  title: "NIST FIPS 204 - ML-DSA",
  url: "https://csrc.nist.gov/pubs/fips/204/final",
};

const fips205: PQCReference = {
  title: "NIST FIPS 205 - SLH-DSA",
  url: "https://csrc.nist.gov/pubs/fips/205/final",
};

const rfc7748: PQCReference = {
  title: "RFC 7748 - Elliptic Curves",
  url: "https://www.rfc-editor.org/rfc/rfc7748",
};

const rfc7919: PQCReference = {
  title: "RFC 7919 - FFDHE",
  url: "https://www.rfc-editor.org/rfc/rfc7919",
};

const rfc8422: PQCReference = {
  title: "RFC 8422 - ECC for TLS",
  url: "https://www.rfc-editor.org/rfc/rfc8422",
};

const rfc8017: PQCReference = {
  title: "RFC 8017 - RSA Cryptography",
  url: "https://www.rfc-editor.org/rfc/rfc8017",
};

const rfc8032: PQCReference = {
  title: "RFC 8032 - EdDSA",
  url: "https://www.rfc-editor.org/rfc/rfc8032",
};

const rfc8446: PQCReference = {
  title: "RFC 8446 - TLS 1.3",
  url: "https://www.rfc-editor.org/rfc/rfc8446",
};

const rfc10024: PQCReference = {
  title: "RFC 10024 - Hybrid ECDHE-ML-KEM",
  url: "https://www.rfc-editor.org/rfc/rfc10024",
};

const ianaTLS: PQCReference = {
  title: "IANA TLS Parameters",
  url: "https://www.iana.org/assignments/tls-parameters/",
};

const mlkemTLS: PQCReference = {
  title: "IETF ML-KEM for TLS",
  url: "https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/",
};


// ==========================================
// 2. Classical Algorithm Factory
// ==========================================

function classical(
  id: string,
  name: string,
  family: PQCAlgorithmFamily,
  purpose: PQCAlgorithmPurpose,
  aliases: string[],
  description: string,
  references: PQCReference[]
): PQCAlgorithmDefinition {

  return {
    id,
    name,
    aliases,
    family,
    purpose,
    classification: "CLASSICAL",
    standardizationStatus: "STANDARDIZED",
    nistSecurityCategory: null,
    components: [],
    description,
    references,
  };

}


// ==========================================
// 3. Classical Algorithm Registry
// ==========================================

const classicalAlgorithms: PQCAlgorithmDefinition[] = [

  classical(
    "x25519", "X25519", "ECDHE",
    "KEY_ESTABLISHMENT",
    [],
    "Classical elliptic curve key establishment.",
    [rfc7748]
  ),

  classical(
    "x448", "X448", "ECDHE",
    "KEY_ESTABLISHMENT",
    [],
    "Classical elliptic curve key establishment.",
    [rfc7748]
  ),

  classical(
    "secp256r1", "secp256r1", "ECDHE",
    "KEY_ESTABLISHMENT",
    ["P-256", "prime256v1"],
    "Classical NIST P-256 elliptic curve group.",
    [rfc8422]
  ),

  classical(
    "secp384r1", "secp384r1", "ECDHE",
    "KEY_ESTABLISHMENT",
    ["P-384"],
    "Classical NIST P-384 elliptic curve group.",
    [rfc8422]
  ),

  classical(
    "ffdhe2048", "ffdhe2048", "FFDHE",
    "KEY_ESTABLISHMENT",
    [],
    "Classical finite-field Diffie-Hellman group.",
    [rfc7919]
  ),

  classical(
    "ffdhe3072", "ffdhe3072", "FFDHE",
    "KEY_ESTABLISHMENT",
    [],
    "Classical finite-field Diffie-Hellman group.",
    [rfc7919]
  ),

  classical(
    "rsa-pss", "RSA-PSS", "RSA",
    "DIGITAL_SIGNATURE",
    [
      "rsa_pss_rsae_sha256",
      "rsa_pss_rsae_sha384",
      "rsa_pss_rsae_sha512",
      "rsa_pss_pss_sha256",
      "rsa_pss_pss_sha384",
      "rsa_pss_pss_sha512",
    ],
    "Classical RSA probabilistic signature scheme.",
    [rfc8017, rfc8446]
  ),

  classical(
    "rsa-pkcs1", "RSA-PKCS1", "RSA",
    "DIGITAL_SIGNATURE",
    [
      "rsa_pkcs1_sha256",
      "rsa_pkcs1_sha384",
      "rsa_pkcs1_sha512",
      "sha256WithRSAEncryption",
    ],
    "Classical RSA PKCS#1 v1.5 signature scheme.",
    [rfc8017]
  ),

  classical(
    "ecdsa-p256", "ECDSA P-256", "ECDSA",
    "DIGITAL_SIGNATURE",
    ["ecdsa_secp256r1_sha256"],
    "Classical ECDSA authentication using P-256.",
    [rfc8422, rfc8446]
  ),

  classical(
    "ecdsa-p384", "ECDSA P-384", "ECDSA",
    "DIGITAL_SIGNATURE",
    ["ecdsa_secp384r1_sha384"],
    "Classical ECDSA authentication using P-384.",
    [rfc8422, rfc8446]
  ),

  classical(
    "ed25519", "Ed25519", "EDDSA",
    "DIGITAL_SIGNATURE",
    [],
    "Classical Edwards-curve digital signature.",
    [rfc8032]
  ),

  classical(
    "ed448", "Ed448", "EDDSA",
    "DIGITAL_SIGNATURE",
    [],
    "Classical Edwards-curve digital signature.",
    [rfc8032]
  ),

];


// ==========================================
// 4. ML-KEM Algorithm Registry
// ==========================================

const mlkemAlgorithms: PQCAlgorithmDefinition[] = (

  [
    [512, 1],
    [768, 3],
    [1024, 5],
  ] as const

).map(([parameter, category]) => ({

  id: `ml-kem-${parameter}`,

  name: `ML-KEM-${parameter}`,

  aliases: [`MLKEM${parameter}`],

  family: "ML_KEM",

  purpose: "KEY_ESTABLISHMENT",

  classification: "POST_QUANTUM",

  standardizationStatus: "STANDARDIZED",

  nistSecurityCategory: category,

  components: [],

  description:
    `NIST-standardized ML-KEM parameter set ${parameter}.`,

  references: [fips203],

}));


// ==========================================
// 5. ML-DSA Algorithm Registry
// ==========================================

const mldsaAlgorithms: PQCAlgorithmDefinition[] = (

  [
    [44, 2],
    [65, 3],
    [87, 5],
  ] as const

).map(([parameter, category]) => ({

  id: `ml-dsa-${parameter}`,

  name: `ML-DSA-${parameter}`,

  aliases: [
    `MLDSA${parameter}`,
    `mldsa${parameter}`,
  ],

  family: "ML_DSA",

  purpose: "DIGITAL_SIGNATURE",

  classification: "POST_QUANTUM",

  standardizationStatus: "STANDARDIZED",

  nistSecurityCategory: category,

  components: [],

  description:
    `NIST-standardized ML-DSA parameter set ${parameter}.`,

  references: [fips204],

}));


// ==========================================
// 6. SLH-DSA Algorithm Registry
// ==========================================

const slhdsaAlgorithms: PQCAlgorithmDefinition[] = [];

for (const hash of ["SHA2", "SHAKE"] as const) {

  for (const [parameter, category] of [
    [128, 1],
    [192, 3],
    [256, 5],
  ] as const) {

    for (const variant of ["s", "f"] as const) {

      const name =
        `SLH-DSA-${hash}-${parameter}${variant}`;

      slhdsaAlgorithms.push({

        id: name.toLowerCase(),

        name,

        aliases: [],

        family: "SLH_DSA",

        purpose: "DIGITAL_SIGNATURE",

        classification: "POST_QUANTUM",

        standardizationStatus: "STANDARDIZED",

        nistSecurityCategory: category,

        components: [],

        description:
          "NIST-standardized stateless hash-based digital signature algorithm.",

        references: [fips205],

      });

    }

  }

}


// ==========================================
// 7. Hybrid Algorithm Registry
// ==========================================

function hybrid(
  name: string,
  components: string[]
): PQCAlgorithmDefinition {

  return {

    id: name.toLowerCase(),

    name,

    aliases: [],

    family: "HYBRID",

    purpose: "KEY_ESTABLISHMENT",

    classification: "HYBRID",

    standardizationStatus: "STANDARDIZED",

    nistSecurityCategory: null,

    components,

    description:
      "Hybrid classical and post-quantum key establishment.",

    references: [rfc10024, fips203],

  };

}

const hybridAlgorithms = [

  hybrid(
    "X25519MLKEM768",
    ["x25519", "ml-kem-768"]
  ),

  hybrid(
    "SecP256r1MLKEM768",
    ["secp256r1", "ml-kem-768"]
  ),

  hybrid(
    "SecP384r1MLKEM1024",
    ["secp384r1", "ml-kem-1024"]
  ),

];


// ==========================================
// 8. Consolidated Registry
// ==========================================

const algorithms: PQCAlgorithmDefinition[] = [

  ...classicalAlgorithms,

  ...mlkemAlgorithms,

  ...mldsaAlgorithms,

  ...slhdsaAlgorithms,

  ...hybridAlgorithms,

];


// ==========================================
// 9. TLS Protocol Bindings
// ==========================================

function groupBinding(
  algorithmId: string,
  identifier: string,
  codePoint: number,
  reference: PQCReference,
  status: PQCTLSBinding["standardizationStatus"]
    = "STANDARDIZED"
): PQCTLSBinding {

  return {

    id: `group-${identifier.toLowerCase()}`,

    algorithmId,

    identifier,

    identifierType: "SUPPORTED_GROUP",

    codePoint,

    standardizationStatus: status,

    references: [reference, ianaTLS],

  };

}

function signatureBinding(
  algorithmId: string,
  identifier: string,
  codePoint: number
): PQCTLSBinding {

  return {

    id: `signature-${identifier}`,

    algorithmId,

    identifier,

    identifierType: "SIGNATURE_SCHEME",

    codePoint,

    standardizationStatus: "STANDARDIZED",

    references: [rfc8446, ianaTLS],

  };

}

const bindings: PQCTLSBinding[] = [

  groupBinding("x25519", "x25519", 29, rfc7748),

  groupBinding("x448", "x448", 30, rfc7748),

  groupBinding("secp256r1", "secp256r1", 23, rfc8422),

  groupBinding("secp384r1", "secp384r1", 24, rfc8422),

  groupBinding("ffdhe2048", "ffdhe2048", 256, rfc7919),

  groupBinding("ffdhe3072", "ffdhe3072", 257, rfc7919),

  groupBinding(
    "ml-kem-512", "MLKEM512",
    512, mlkemTLS, "UNKNOWN"
  ),

  groupBinding(
    "ml-kem-768", "MLKEM768",
    513, mlkemTLS, "UNKNOWN"
  ),

  groupBinding(
    "ml-kem-1024", "MLKEM1024",
    514, mlkemTLS, "UNKNOWN"
  ),

  groupBinding(
    "secp256r1mlkem768",
    "SecP256r1MLKEM768",
    4587, rfc10024
  ),

  groupBinding(
    "x25519mlkem768",
    "X25519MLKEM768",
    4588, rfc10024
  ),

  groupBinding(
    "secp384r1mlkem1024",
    "SecP384r1MLKEM1024",
    4589, rfc10024
  ),

  signatureBinding(
    "rsa-pss", "rsa_pss_rsae_sha256", 0x0804
  ),

  signatureBinding(
    "rsa-pss", "rsa_pss_rsae_sha384", 0x0805
  ),

  signatureBinding(
    "rsa-pss", "rsa_pss_rsae_sha512", 0x0806
  ),

  signatureBinding(
    "rsa-pss", "rsa_pss_pss_sha256", 0x0809
  ),

  signatureBinding(
    "rsa-pss", "rsa_pss_pss_sha384", 0x080A
  ),

  signatureBinding(
    "rsa-pss", "rsa_pss_pss_sha512", 0x080B
  ),

  signatureBinding(
    "rsa-pkcs1", "rsa_pkcs1_sha256", 0x0401
  ),

  signatureBinding(
    "rsa-pkcs1", "rsa_pkcs1_sha384", 0x0501
  ),

  signatureBinding(
    "rsa-pkcs1", "rsa_pkcs1_sha512", 0x0601
  ),

  signatureBinding(
    "ecdsa-p256", "ecdsa_secp256r1_sha256", 0x0403
  ),

  signatureBinding(
    "ecdsa-p384", "ecdsa_secp384r1_sha384", 0x0503
  ),

  signatureBinding("ed25519", "ed25519", 0x0807),

  signatureBinding("ed448", "ed448", 0x0808),

];


// ==========================================
// 10. Registry Lookup Functions
// ==========================================

export function normalizePQCAlgorithmName(
  name: string
): string {

  return name.trim().toLowerCase();

}

export function getPQCAlgorithms():
  PQCAlgorithmDefinition[] {

  return structuredClone(algorithms);

}

export function findPQCAlgorithm(
  name: string,
  purpose?: PQCAlgorithmPurpose
): PQCAlgorithmDefinition | undefined {

  const normalized =
    normalizePQCAlgorithmName(name);

  if (!normalized) return undefined;

  const result = algorithms.find(item =>

    (!purpose || item.purpose === purpose) &&

    [item.id, item.name, ...item.aliases].some(
      candidate =>
        normalizePQCAlgorithmName(candidate)
          === normalized
    )

  );

  return result
    ? structuredClone(result)
    : undefined;

}

export function getPQCAlgorithmsByFamily(
  family: PQCAlgorithmFamily
): PQCAlgorithmDefinition[] {

  return structuredClone(
    algorithms.filter(item => item.family === family)
  );

}

export function getPQCAlgorithmsByPurpose(
  purpose: PQCAlgorithmPurpose
): PQCAlgorithmDefinition[] {

  return structuredClone(
    algorithms.filter(item => item.purpose === purpose)
  );

}

export function classifyPQCAlgorithm(
  name: string,
  purpose?: PQCAlgorithmPurpose
): PQCClassification {

  return findPQCAlgorithm(name, purpose)
    ?.classification ?? "UNKNOWN";

}

export function getPQCTLSBindings():
  PQCTLSBinding[] {

  return structuredClone(bindings);

}

export function findPQCTLSBinding(
  identifier: string,
  type: PQCTLSBinding["identifierType"]
): PQCTLSBinding | undefined {

  const normalized =
    normalizePQCAlgorithmName(identifier);

  const result = bindings.find(item =>

    item.identifierType === type &&

    normalizePQCAlgorithmName(item.identifier)
      === normalized

  );

  return result
    ? structuredClone(result)
    : undefined;

}

export function findPQCTLSBindingByCodePoint(
  codePoint: number,
  type: PQCTLSBinding["identifierType"]
): PQCTLSBinding | undefined {

  if (
    !Number.isInteger(codePoint) ||
    codePoint < 0 ||
    codePoint > 65535
  ) {

    return undefined;

  }

  const result = bindings.find(item =>

    item.identifierType === type &&
    item.codePoint === codePoint

  );

  return result
    ? structuredClone(result)
    : undefined;

}

export function getPQCAlgorithmComponents(
  name: string
): PQCAlgorithmDefinition[] {

  const algorithm = findPQCAlgorithm(name);

  if (!algorithm) return [];

  return algorithm.components.flatMap(id => {

    const component = findPQCAlgorithm(id);

    return component ? [component] : [];

  });

}
