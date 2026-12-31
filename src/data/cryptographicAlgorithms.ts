
import type {
  AlgorithmCategory,
  CryptographicAlgorithm,
  TechnicalReference,
} from "../types/securityAssessment";


// ==========================================
// Authoritative technical references
// ==========================================

export const references = {

  tls13: {
    title: "RFC 8446 - TLS 1.3",
    url: "https://www.rfc-editor.org/rfc/rfc8446",
  },

  tls12: {
    title: "RFC 5246 - TLS 1.2",
    url: "https://www.rfc-editor.org/rfc/rfc5246",
  },

  tlsRecommendations: {
    title: "RFC 9325 - Secure Use of TLS and DTLS",
    url: "https://www.rfc-editor.org/rfc/rfc9325",
  },

  deprecatedTLS: {
    title: "RFC 8996 - Deprecating TLS 1.0 and TLS 1.1",
    url: "https://www.rfc-editor.org/rfc/rfc8996",
  },

  ssl3: {
    title: "RFC 7568 - Deprecating SSL 3.0",
    url: "https://www.rfc-editor.org/rfc/rfc7568",
  },

  rc4: {
    title: "RFC 7465 - Prohibiting RC4 Cipher Suites",
    url: "https://www.rfc-editor.org/rfc/rfc7465",
  },

  ellipticCurves: {
    title: "RFC 7748 - Elliptic Curves for Security",
    url: "https://www.rfc-editor.org/rfc/rfc7748",
  },

  tlsECC: {
    title: "RFC 8422 - ECC Cipher Suites for TLS",
    url: "https://www.rfc-editor.org/rfc/rfc8422",
  },

  ffdhe: {
    title: "RFC 7919 - Negotiated Finite Field Diffie-Hellman",
    url: "https://www.rfc-editor.org/rfc/rfc7919",
  },

  aes: {
    title: "NIST FIPS 197 - Advanced Encryption Standard",
    url: "https://csrc.nist.gov/pubs/fips/197/final",
  },

  gcm: {
    title: "NIST SP 800-38D - Galois/Counter Mode",
    url: "https://csrc.nist.gov/pubs/sp/800/38/d/final",
  },

  chacha: {
    title: "RFC 8439 - ChaCha20 and Poly1305",
    url: "https://www.rfc-editor.org/rfc/rfc8439",
  },

  rsa: {
    title: "RFC 8017 - PKCS #1 RSA Cryptography",
    url: "https://www.rfc-editor.org/rfc/rfc8017",
  },

  eddsa: {
    title: "RFC 8032 - Edwards-Curve Digital Signature Algorithm",
    url: "https://www.rfc-editor.org/rfc/rfc8032",
  },

  mlkem: {
    title: "NIST FIPS 203 - ML-KEM",
    url: "https://csrc.nist.gov/pubs/fips/203/final",
  },

  mldsa: {
    title: "NIST FIPS 204 - ML-DSA",
    url: "https://csrc.nist.gov/pubs/fips/204/final",
  },

  hybridTLS: {
    title: "IETF ECDHE-MLKEM TLS Specification",
    url: "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/",
  },

  sha: {
    title: "NIST FIPS 180-4 - Secure Hash Standard",
    url: "https://csrc.nist.gov/pubs/fips/180-4/upd1/final",
  },

  keyManagement: {
    title: "NIST SP 800-57 Part 1 Revision 5",
    url: "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final",
  },

} satisfies Record<string, TechnicalReference>;


// ==========================================
// Protocol knowledge base
// ==========================================

export const protocolAlgorithms:
  CryptographicAlgorithm[] = [

  {
    id: "tls13",
    name: "TLS 1.3",
    category: "PROTOCOL",
    classification: "MODERN",
    quantumClassification: "NOT_APPLICABLE",
    description:
      "Modern TLS protocol with authenticated encryption.",
    recommendation:
      "Prefer TLS 1.3 where client and server compatibility permits.",
    references: [
      references.tls13,
      references.tlsRecommendations,
    ],
    aliases: ["TLSv1.3", "TLS1.3"],
  },

  {
    id: "tls12",
    name: "TLS 1.2",
    category: "PROTOCOL",
    classification: "ACCEPTABLE",
    quantumClassification: "NOT_APPLICABLE",
    description:
      "Security depends on the negotiated cipher suite and configuration.",
    recommendation:
      "Use approved AEAD cipher suites and ephemeral key exchange.",
    references: [
      references.tls12,
      references.tlsRecommendations,
    ],
    aliases: ["TLSv1.2", "TLS1.2"],
  },

  {
    id: "tls11",
    name: "TLS 1.1",
    category: "PROTOCOL",
    classification: "DEPRECATED",
    quantumClassification: "NOT_APPLICABLE",
    description:
      "Deprecated TLS protocol version.",
    recommendation:
      "Disable TLS 1.1 and migrate to TLS 1.2 or TLS 1.3.",
    references: [references.deprecatedTLS],
    aliases: ["TLSv1.1", "TLS1.1"],
  },

  {
    id: "tls10",
    name: "TLS 1.0",
    category: "PROTOCOL",
    classification: "DEPRECATED",
    quantumClassification: "NOT_APPLICABLE",
    description:
      "Deprecated TLS protocol version.",
    recommendation:
      "Disable TLS 1.0.",
    references: [references.deprecatedTLS],
    aliases: ["TLSv1", "TLSv1.0", "TLS1.0"],
  },

  {
    id: "ssl3",
    name: "SSL 3.0",
    category: "PROTOCOL",
    classification: "INSECURE",
    quantumClassification: "NOT_APPLICABLE",
    description:
      "Obsolete and insecure SSL protocol.",
    recommendation:
      "Disable SSL 3.0.",
    references: [references.ssl3],
    aliases: ["SSLv3", "SSL3.0"],
  },

];


// ==========================================
// Cipher suite knowledge base
// ==========================================

export const cipherSuiteAlgorithms:
  CryptographicAlgorithm[] = [

  {
    id: "tls13-aes128-gcm",
    name: "TLS_AES_128_GCM_SHA256",
    category: "CIPHER_SUITE",
    classification: "MODERN",
    quantumClassification: "NOT_APPLICABLE",
    description:
      "TLS 1.3 AES-128-GCM authenticated encryption with SHA-256.",
    recommendation:
      "Suitable for modern TLS configurations.",
    references: [
      references.tls13,
      references.aes,
      references.gcm,
    ],
    keySizeBits: 128,
    hashSizeBits: 256,
    authenticatedEncryption: true,
    forwardSecrecy: "NOT_APPLICABLE",
  },

  {
    id: "tls13-aes256-gcm",
    name: "TLS_AES_256_GCM_SHA384",
    category: "CIPHER_SUITE",
    classification: "MODERN",
    quantumClassification: "NOT_APPLICABLE",
    description:
      "TLS 1.3 AES-256-GCM authenticated encryption with SHA-384.",
    recommendation:
      "Consider where higher symmetric security margins are required.",
    references: [
      references.tls13,
      references.aes,
      references.gcm,
    ],
    keySizeBits: 256,
    hashSizeBits: 384,
    authenticatedEncryption: true,
    forwardSecrecy: "NOT_APPLICABLE",
  },

  {
    id: "tls13-chacha20",
    name: "TLS_CHACHA20_POLY1305_SHA256",
    category: "CIPHER_SUITE",
    classification: "MODERN",
    quantumClassification: "NOT_APPLICABLE",
    description:
      "TLS 1.3 ChaCha20-Poly1305 authenticated encryption.",
    recommendation:
      "Suitable for modern TLS configurations.",
    references: [
      references.tls13,
      references.chacha,
    ],
    keySizeBits: 256,
    hashSizeBits: 256,
    authenticatedEncryption: true,
    forwardSecrecy: "NOT_APPLICABLE",
  },

  {
    id: "tls12-ecdhe-rsa-aes128",
    name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    category: "CIPHER_SUITE",
    classification: "ACCEPTABLE",
    quantumClassification: "CLASSICAL",
    description:
      "Ephemeral ECDH, RSA authentication and AES-128-GCM.",
    recommendation:
      "Acceptable for TLS 1.2 when configured securely.",
    references: [references.tlsRecommendations],
    aliases: ["ECDHE-RSA-AES128-GCM-SHA256"],
    keySizeBits: 128,
    hashSizeBits: 256,
    authenticatedEncryption: true,
    forwardSecrecy: "SUPPORTED",
  },

  {
    id: "tls12-ecdhe-rsa-aes256",
    name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    category: "CIPHER_SUITE",
    classification: "ACCEPTABLE",
    quantumClassification: "CLASSICAL",
    description:
      "Ephemeral ECDH, RSA authentication and AES-256-GCM.",
    recommendation:
      "Acceptable for securely configured TLS 1.2.",
    references: [references.tlsRecommendations],
    aliases: ["ECDHE-RSA-AES256-GCM-SHA384"],
    keySizeBits: 256,
    hashSizeBits: 384,
    authenticatedEncryption: true,
    forwardSecrecy: "SUPPORTED",
  },

  {
    id: "tls12-ecdhe-ecdsa-aes128",
    name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    category: "CIPHER_SUITE",
    classification: "ACCEPTABLE",
    quantumClassification: "CLASSICAL",
    description:
      "Ephemeral ECDH, ECDSA authentication and AES-128-GCM.",
    recommendation:
      "Acceptable for securely configured TLS 1.2.",
    references: [references.tlsRecommendations],
    aliases: ["ECDHE-ECDSA-AES128-GCM-SHA256"],
    keySizeBits: 128,
    hashSizeBits: 256,
    authenticatedEncryption: true,
    forwardSecrecy: "SUPPORTED",
  },

  {
    id: "tls12-ecdhe-ecdsa-aes256",
    name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    category: "CIPHER_SUITE",
    classification: "ACCEPTABLE",
    quantumClassification: "CLASSICAL",
    description:
      "Ephemeral ECDH, ECDSA authentication and AES-256-GCM.",
    recommendation:
      "Acceptable for securely configured TLS 1.2.",
    references: [references.tlsRecommendations],
    aliases: ["ECDHE-ECDSA-AES256-GCM-SHA384"],
    keySizeBits: 256,
    hashSizeBits: 384,
    authenticatedEncryption: true,
    forwardSecrecy: "SUPPORTED",
  },

  {
    id: "tls12-rsa-aes128",
    name: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    category: "CIPHER_SUITE",
    classification: "LEGACY",
    quantumClassification: "CLASSICAL",
    description:
      "Static RSA key transport without forward secrecy.",
    recommendation:
      "Disable static RSA key transport and prefer ephemeral exchange.",
    references: [references.tlsRecommendations],
    aliases: ["AES128-GCM-SHA256"],
    keySizeBits: 128,
    authenticatedEncryption: true,
    forwardSecrecy: "NOT_SUPPORTED",
  },

  {
    id: "tls12-rsa-cbc",
    name: "TLS_RSA_WITH_AES_128_CBC_SHA",
    category: "CIPHER_SUITE",
    classification: "LEGACY",
    quantumClassification: "CLASSICAL",
    description:
      "Static RSA key transport with legacy CBC record protection.",
    recommendation:
      "Migrate to ephemeral key exchange and AEAD encryption.",
    references: [references.tlsRecommendations],
    aliases: ["AES128-SHA"],
    keySizeBits: 128,
    authenticatedEncryption: false,
    forwardSecrecy: "NOT_SUPPORTED",
  },

  {
    id: "tls-rc4",
    name: "TLS_RSA_WITH_RC4_128_SHA",
    category: "CIPHER_SUITE",
    classification: "INSECURE",
    quantumClassification: "CLASSICAL",
    description:
      "Prohibited RC4-based cipher suite.",
    recommendation:
      "Disable all RC4 cipher suites.",
    references: [references.rc4],
    aliases: ["RC4-SHA"],
    authenticatedEncryption: false,
    forwardSecrecy: "NOT_SUPPORTED",
  },

  {
    id: "tls-3des",
    name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    category: "CIPHER_SUITE",
    classification: "DEPRECATED",
    quantumClassification: "CLASSICAL",
    description:
      "Legacy 3DES cipher suite with a small block size.",
    recommendation:
      "Disable 3DES and migrate to modern AEAD cipher suites.",
    references: [references.tlsRecommendations],
    aliases: ["DES-CBC3-SHA"],
    authenticatedEncryption: false,
    forwardSecrecy: "NOT_SUPPORTED",
  },

];


// ==========================================
// Key exchange knowledge base
// ==========================================

export const keyExchangeAlgorithms:
  CryptographicAlgorithm[] = [

  {
    id: "x25519",
    name: "X25519",
    category: "KEY_EXCHANGE",
    classification: "MODERN",
    quantumClassification: "CLASSICAL",
    description:
      "Modern elliptic-curve Diffie-Hellman key establishment.",
    recommendation:
      "Evaluate hybrid PQC migration for long-lived confidential data.",
    references: [
      references.ellipticCurves,
      references.tls13,
    ],
    classicalSecurityBits: 128,
    forwardSecrecy: "CONDITIONAL",
  },

  {
    id: "secp256r1",
    name: "secp256r1",
    category: "KEY_EXCHANGE",
    classification: "MODERN",
    quantumClassification: "CLASSICAL",
    description:
      "NIST P-256 elliptic curve.",
    recommendation:
      "Suitable for classical security; evaluate hybrid PQC support.",
    references: [
      references.tlsECC,
      references.keyManagement,
    ],
    aliases: ["P-256", "prime256v1"],
    classicalSecurityBits: 128,
    forwardSecrecy: "CONDITIONAL",
  },

  {
    id: "secp384r1",
    name: "secp384r1",
    category: "KEY_EXCHANGE",
    classification: "MODERN",
    quantumClassification: "CLASSICAL",
    description:
      "NIST P-384 elliptic curve.",
    recommendation:
      "Suitable for classical security; evaluate hybrid PQC support.",
    references: [
      references.tlsECC,
      references.keyManagement,
    ],
    aliases: ["P-384"],
    classicalSecurityBits: 192,
    forwardSecrecy: "CONDITIONAL",
  },

  {
    id: "x448",
    name: "X448",
    category: "KEY_EXCHANGE",
    classification: "MODERN",
    quantumClassification: "CLASSICAL",
    description:
      "Classical elliptic-curve Diffie-Hellman group.",
    recommendation:
      "Evaluate hybrid PQC alternatives where supported.",
    references: [references.ellipticCurves],
    classicalSecurityBits: 224,
    forwardSecrecy: "CONDITIONAL",
  },

  {
    id: "ffdhe2048",
    name: "ffdhe2048",
    category: "KEY_EXCHANGE",
    classification: "ACCEPTABLE",
    quantumClassification: "CLASSICAL",
    description:
      "Standardized 2048-bit finite-field Diffie-Hellman group.",
    recommendation:
      "Evaluate stronger groups and hybrid PQC alternatives.",
    references: [
      references.ffdhe,
      references.keyManagement,
    ],
    forwardSecrecy: "CONDITIONAL",
  },

  {
    id: "x25519mlkem768",
    name: "X25519MLKEM768",
    category: "KEY_EXCHANGE",
    classification: "MODERN",
    quantumClassification: "HYBRID_PQC",
    description:
      "Hybrid X25519 and ML-KEM-768 key establishment.",
    recommendation:
      "Validate interoperability and implementation support.",
    references: [
      references.mlkem,
      references.hybridTLS,
    ],
    forwardSecrecy: "CONDITIONAL",
  },

  {
    id: "secp256r1mlkem768",
    name: "SecP256r1MLKEM768",
    category: "KEY_EXCHANGE",
    classification: "MODERN",
    quantumClassification: "HYBRID_PQC",
    description:
      "Hybrid NIST P-256 and ML-KEM-768 key establishment.",
    recommendation:
      "Validate interoperability and applicable security policies.",
    references: [
      references.mlkem,
      references.hybridTLS,
    ],
    forwardSecrecy: "CONDITIONAL",
  },

  {
    id: "secp384r1mlkem1024",
    name: "SecP384r1MLKEM1024",
    category: "KEY_EXCHANGE",
    classification: "MODERN",
    quantumClassification: "HYBRID_PQC",
    description:
      "Hybrid NIST P-384 and ML-KEM-1024 key establishment.",
    recommendation:
      "Validate interoperability and implementation support.",
    references: [
      references.mlkem,
      references.hybridTLS,
    ],
    forwardSecrecy: "CONDITIONAL",
  },

];


// ==========================================
// Signature scheme knowledge base
// ==========================================

export const signatureAlgorithms:
  CryptographicAlgorithm[] = [

  {
    id: "rsa-pss-sha256",
    name: "rsa_pss_rsae_sha256",
    category: "SIGNATURE_SCHEME",
    classification: "MODERN",
    quantumClassification: "CLASSICAL",
    description:
      "RSA-PSS authentication using SHA-256.",
    recommendation:
      "Validate RSA key size and plan PQC authentication migration.",
    references: [
      references.rsa,
      references.tls13,
    ],
    hashSizeBits: 256,
  },

  {
    id: "rsa-pss-sha384",
    name: "rsa_pss_rsae_sha384",
    category: "SIGNATURE_SCHEME",
    classification: "MODERN",
    quantumClassification: "CLASSICAL",
    description:
      "RSA-PSS authentication using SHA-384.",
    recommendation:
      "Validate RSA key size and plan PQC authentication migration.",
    references: [
      references.rsa,
      references.tls13,
    ],
    hashSizeBits: 384,
  },

  {
    id: "ecdsa-p256",
    name: "ecdsa_secp256r1_sha256",
    category: "SIGNATURE_SCHEME",
    classification: "MODERN",
    quantumClassification: "CLASSICAL",
    description:
      "ECDSA authentication using P-256 and SHA-256.",
    recommendation:
      "Plan migration to post-quantum authentication.",
    references: [references.tls13],
    classicalSecurityBits: 128,
    hashSizeBits: 256,
  },

  {
    id: "ecdsa-p384",
    name: "ecdsa_secp384r1_sha384",
    category: "SIGNATURE_SCHEME",
    classification: "MODERN",
    quantumClassification: "CLASSICAL",
    description:
      "ECDSA authentication using P-384 and SHA-384.",
    recommendation:
      "Plan migration to post-quantum authentication.",
    references: [references.tls13],
    classicalSecurityBits: 192,
    hashSizeBits: 384,
  },

  {
    id: "ed25519",
    name: "ed25519",
    category: "SIGNATURE_SCHEME",
    classification: "MODERN",
    quantumClassification: "CLASSICAL",
    description:
      "Edwards-curve digital signature algorithm.",
    recommendation:
      "Plan migration to post-quantum authentication.",
    references: [
      references.eddsa,
      references.tls13,
    ],
    classicalSecurityBits: 128,
  },

  {
    id: "rsa-pkcs1-sha256",
    name: "rsa_pkcs1_sha256",
    category: "SIGNATURE_SCHEME",
    classification: "ACCEPTABLE",
    quantumClassification: "CLASSICAL",
    description:
      "RSA PKCS#1 v1.5 signature using SHA-256.",
    recommendation:
      "Prefer RSA-PSS for TLS 1.3 handshake authentication.",
    references: [
      references.rsa,
      references.tls13,
    ],
    hashSizeBits: 256,
  },

  {
    id: "rsa-pkcs1-sha1",
    name: "rsa_pkcs1_sha1",
    category: "SIGNATURE_SCHEME",
    classification: "DEPRECATED",
    quantumClassification: "CLASSICAL",
    description:
      "Legacy RSA signature using SHA-1.",
    recommendation:
      "Disable SHA-1 handshake signatures.",
    references: [references.tlsRecommendations],
    hashSizeBits: 160,
  },

  {
    id: "ecdsa-sha1",
    name: "ecdsa_sha1",
    category: "SIGNATURE_SCHEME",
    classification: "DEPRECATED",
    quantumClassification: "CLASSICAL",
    description:
      "Legacy ECDSA signature using SHA-1.",
    recommendation:
      "Disable SHA-1 handshake signatures.",
    references: [references.tlsRecommendations],
    hashSizeBits: 160,
  },

];


// ==========================================
// Combined algorithm registry
// ==========================================

export const cryptographicAlgorithms:
  CryptographicAlgorithm[] = [

  ...protocolAlgorithms,

  ...cipherSuiteAlgorithms,

  ...keyExchangeAlgorithms,

  ...signatureAlgorithms,

];


// ==========================================
// Normalize algorithm names
// ==========================================

export function normalizeAlgorithmName(
  name: string
): string {

  return name.trim().toLowerCase();

}


// ==========================================
// Look up an algorithm
// ==========================================

export function findAlgorithm(
  category: AlgorithmCategory,
  name: string
): CryptographicAlgorithm | undefined {

  const normalized =
    normalizeAlgorithmName(name);

  return cryptographicAlgorithms.find(
    algorithm => {

      if (algorithm.category !== category) {
        return false;
      }

      const names = [
        algorithm.name,
        ...(algorithm.aliases ?? []),
      ];

      return names.some(
        value =>
          normalizeAlgorithmName(value) ===
          normalized
      );

    }
  );

}


// ==========================================
// Retrieve algorithms by category
// ==========================================

export function getAlgorithmsByCategory(
  category: AlgorithmCategory
): CryptographicAlgorithm[] {

  return cryptographicAlgorithms.filter(
    algorithm =>
      algorithm.category === category
  );

}
