
import type {
  CertificateIdentity,
  CertificateMetadata,
  CertificateScenario,
} from "../types/certificate";


// ==========================================
// Fixed simulation assessment date
// ==========================================

export const SIMULATION_TIME =
  "2026-12-27T12:00:00Z";


// ==========================================
// Certificate identities
// ==========================================

function createIdentity(
  commonName: string
): CertificateIdentity {

  return {
    commonName,
    organization: "TLS Reality Lab",
    organizationalUnit: null,
    country: "US",
    distinguishedName:
      `CN=${commonName},O=TLS Reality Lab,C=US`,
  };

}

const rootIdentity = createIdentity(
  "TLS Reality Lab Root CA"
);

const intermediateIdentity = createIdentity(
  "TLS Reality Lab Issuing CA"
);


// ==========================================
// Root CA metadata
// ==========================================

const rootCertificate: CertificateMetadata = {

  id: "root-ca",

  role: "ROOT",

  version: 3,

  subject: rootIdentity,

  issuer: rootIdentity,

  serialNumber: "1001",

  validity: {
    notBefore: "2025-01-01T00:00:00Z",
    notAfter: "2035-01-01T00:00:00Z",
  },

  subjectAlternativeNames: [],

  publicKey: {
    algorithm: "RSA",
    sizeBits: 4096,
    curve: null,
    parameterSet: null,
  },

  signatureAlgorithm:
    "sha384WithRSAEncryption",

  keyUsage: [
    "keyCertSign",
    "cRLSign",
  ],

  extendedKeyUsage: null,

  basicConstraints: {
    isCA: true,
    pathLength: 1,
  },

  revocationStatus: "NOT_CHECKED",

  selfIssued: true,

};


// ==========================================
// Intermediate CA metadata
// ==========================================

const intermediateCertificate:
  CertificateMetadata = {

  id: "intermediate-ca",

  role: "INTERMEDIATE",

  version: 3,

  subject: intermediateIdentity,

  issuer: rootIdentity,

  serialNumber: "2001",

  validity: {
    notBefore: "2025-06-01T00:00:00Z",
    notAfter: "2030-06-01T00:00:00Z",
  },

  subjectAlternativeNames: [],

  publicKey: {
    algorithm: "RSA",
    sizeBits: 3072,
    curve: null,
    parameterSet: null,
  },

  signatureAlgorithm:
    "sha384WithRSAEncryption",

  keyUsage: [
    "keyCertSign",
    "cRLSign",
  ],

  extendedKeyUsage: null,

  basicConstraints: {
    isCA: true,
    pathLength: 0,
  },

  revocationStatus: "NOT_CHECKED",

  selfIssued: false,

};


// ==========================================
// Modern ECDSA server certificate
// ==========================================

const leafCertificate: CertificateMetadata = {

  id: "server-leaf",

  role: "LEAF",

  version: 3,

  subject: createIdentity(
    "www.example.com"
  ),

  issuer: intermediateIdentity,

  serialNumber: "3001",

  validity: {
    notBefore: "2026-12-01T00:00:00Z",
    notAfter: "2027-03-01T00:00:00Z",
  },

  subjectAlternativeNames: [
    {
      type: "DNS",
      value: "www.example.com",
    },
    {
      type: "DNS",
      value: "api.example.com",
    },
  ],

  publicKey: {
    algorithm: "ECDSA",
    sizeBits: 256,
    curve: "secp256r1",
    parameterSet: null,
  },

  signatureAlgorithm:
    "sha256WithRSAEncryption",

  keyUsage: [
    "digitalSignature",
  ],

  extendedKeyUsage: [
    "serverAuth",
  ],

  basicConstraints: {
    isCA: false,
    pathLength: null,
  },

  revocationStatus: "NOT_CHECKED",

  selfIssued: false,

};


// ==========================================
// Scenario factory
// ==========================================

function createScenario(
  id: string,
  title: string,
  description: string,
  leafOverrides:
    Partial<CertificateMetadata> = {},
  scenarioOverrides:
    Partial<CertificateScenario> = {}
): CertificateScenario {

  return {

    id,

    title,

    description,

    source: "SIMULATED",

    purpose: "SERVER_AUTH",

    expectedHostname: "www.example.com",

    handshakeSignatureScheme:
      "ecdsa_secp256r1_sha256",

    trustStatus: "ASSUMED",

    assessmentTime: SIMULATION_TIME,

    chain: [

      {
        ...structuredClone(leafCertificate),
        ...structuredClone(leafOverrides),
      },

      structuredClone(
        intermediateCertificate
      ),

      structuredClone(
        rootCertificate
      ),

    ],

    ...structuredClone(scenarioOverrides),

  };

}


// ==========================================
// 1. Modern ECDSA
// ==========================================

export const modernECDSAScenario =
  createScenario(

    "modern-ecdsa",

    "Modern ECDSA Certificate",

    "ECDSA P-256 server certificate signed by an RSA issuing certificate authority."

  );


// ==========================================
// 2. Modern RSA
// ==========================================

export const modernRSAScenario =
  createScenario(

    "modern-rsa",

    "Modern RSA Certificate",

    "RSA 2048 server certificate with SHA-256 certificate signature and RSA-PSS handshake authentication.",

    {
      publicKey: {
        algorithm: "RSA",
        sizeBits: 2048,
        curve: null,
        parameterSet: null,
      },
    },

    {
      handshakeSignatureScheme:
        "rsa_pss_rsae_sha256",
    }

  );


// ==========================================
// 3. Expired certificate
// ==========================================

export const expiredCertificateScenario =
  createScenario(

    "expired-certificate",

    "Expired Server Certificate",

    "The server certificate expired before the simulation assessment date.",

    {
      validity: {
        notBefore: "2026-09-01T00:00:00Z",
        notAfter: "2026-12-01T00:00:00Z",
      },
    }

  );


// ==========================================
// 4. Expiring certificate
// ==========================================

export const expiringCertificateScenario =
  createScenario(

    "expiring-certificate",

    "Expiring Server Certificate",

    "The server certificate expires within the next 30 days.",

    {
      validity: {
        notBefore: "2026-10-15T00:00:00Z",
        notAfter: "2027-01-10T00:00:00Z",
      },
    }

  );


// ==========================================
// 5. Hostname mismatch
// ==========================================

export const hostnameMismatchScenario =
  createScenario(

    "hostname-mismatch",

    "Certificate Hostname Mismatch",

    "The requested hostname is not included in the certificate DNS identities.",

    {},

    {
      expectedHostname:
        "payments.example.com",
    }

  );


// ==========================================
// 6. Legacy cryptography
// ==========================================

export const legacyCertificateScenario =
  createScenario(

    "legacy-certificate",

    "Legacy RSA and SHA-1 Certificate",

    "The server certificate uses an undersized RSA public key and a deprecated SHA-1 certificate signature.",

    {
      publicKey: {
        algorithm: "RSA",
        sizeBits: 1024,
        curve: null,
        parameterSet: null,
      },

      signatureAlgorithm:
        "sha1WithRSAEncryption",
    },

    {
      handshakeSignatureScheme: null,
    }

  );


// ==========================================
// 7. Wildcard certificate
// ==========================================

export const wildcardCertificateScenario =
  createScenario(

    "wildcard-certificate",

    "Wildcard Server Certificate",

    "A wildcard DNS identity covers a single subdomain level.",

    {
      subject: createIdentity(
        "*.example.com"
      ),

      subjectAlternativeNames: [
        {
          type: "DNS",
          value: "*.example.com",
        },
      ],
    },

    {
      expectedHostname:
        "api.example.com",
    }

  );


// ==========================================
// 8. Untrusted certificate
// ==========================================

export const untrustedCertificateScenario =
  createScenario(

    "untrusted-certificate",

    "Untrusted Certificate Chain",

    "The certificate chain is reported as untrusted by the simulated validation context.",

    {},

    {
      trustStatus: "UNTRUSTED",
    }

  );


// ==========================================
// 9. Post-quantum certificate
// ==========================================

const pqcRootCertificate:
  CertificateMetadata = {

  ...structuredClone(rootCertificate),

  publicKey: {
    algorithm: "ML-DSA-87",
    sizeBits: null,
    curve: null,
    parameterSet: "ML-DSA-87",
  },

  signatureAlgorithm: "ML-DSA-87",

};

const pqcIntermediateCertificate:
  CertificateMetadata = {

  ...structuredClone(
    intermediateCertificate
  ),

  publicKey: {
    algorithm: "ML-DSA-65",
    sizeBits: null,
    curve: null,
    parameterSet: "ML-DSA-65",
  },

  signatureAlgorithm: "ML-DSA-87",

};

const pqcLeafCertificate:
  CertificateMetadata = {

  ...structuredClone(leafCertificate),

  publicKey: {
    algorithm: "ML-DSA-65",
    sizeBits: null,
    curve: null,
    parameterSet: "ML-DSA-65",
  },

  signatureAlgorithm: "ML-DSA-65",

};

export const pqcCertificateScenario =
  createScenario(

    "pqc-certificate",

    "Post-Quantum Certificate Chain",

    "Illustrative ML-DSA certificate chain for post-quantum authentication readiness assessment. This does not demonstrate TLS interoperability.",

    {},

    {
      handshakeSignatureScheme: null,

      chain: [
        structuredClone(
          pqcLeafCertificate
        ),

        structuredClone(
          pqcIntermediateCertificate
        ),

        structuredClone(
          pqcRootCertificate
        ),
      ],
    }

  );


// ==========================================
// 10. mTLS client certificate
// ==========================================

export const mtlsClientCertificateScenario =
  createScenario(

    "mtls-client-certificate",

    "Mutual TLS Client Certificate",

    "A client identity certificate intended for mutual TLS authentication.",

    {
      id: "client-leaf",

      subject: createIdentity(
        "application-client"
      ),

      subjectAlternativeNames: [
        {
          type: "URI",
          value:
            "spiffe://example.com/application-client",
        },
      ],

      extendedKeyUsage: [
        "clientAuth",
      ],
    },

    {
      purpose: "CLIENT_AUTH",

      expectedHostname: null,
    }

  );


// ==========================================
// Available certificate scenarios
// ==========================================

export const certificateScenarios:
  CertificateScenario[] = [

  modernECDSAScenario,

  modernRSAScenario,

  expiredCertificateScenario,

  expiringCertificateScenario,

  hostnameMismatchScenario,

  legacyCertificateScenario,

  wildcardCertificateScenario,

  untrustedCertificateScenario,

  pqcCertificateScenario,

  mtlsClientCertificateScenario,

];


// ==========================================
// Default certificate scenario
// ==========================================

export const defaultCertificateScenario =
  modernECDSAScenario;


// ==========================================
// Scenario lookup
// ==========================================

export function getCertificateScenario(
  id: string
): CertificateScenario | undefined {

  const scenario =
    certificateScenarios.find(
      item => item.id === id
    );

  return scenario
    ? structuredClone(scenario)
    : undefined;

}
