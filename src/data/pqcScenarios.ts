import type {
  PQCScenario,
  PQCEndpointCapabilities,
  PQCAuthenticationMetadata,
} from "../types/pqcIntelligence";


// ==========================================
// 1. Common Metadata
// ==========================================

const classicalGroup = "X25519";

const hybridGroup = "X25519MLKEM768";

const pqcGroup = "MLKEM768";

const rsaSignature = "rsa_pss_rsae_sha256";

const ecdsaSignature = "ecdsa_secp256r1_sha256";

const pqcSignature = "mldsa65";


// ==========================================
// 2. Endpoint Capability Factory
// ==========================================

function createCapabilities():
  PQCEndpointCapabilities {

  return {

    supportedProtocols: ["TLS 1.3"],

    supportedGroups: [classicalGroup],

    signatureAlgorithms: [
      rsaSignature,
      ecdsaSignature,
    ],

    certificateSignatureAlgorithms: [
      rsaSignature,
      ecdsaSignature,
    ],

  };

}


// ==========================================
// 3. Authentication Metadata Factories
// ==========================================

function createRSAAuthentication():
  PQCAuthenticationMetadata {

  return {

    certificateChain: [

      {
        publicKeyAlgorithm: "RSA 2048",
        signatureAlgorithm: "sha256WithRSAEncryption",
        issuerPublicKeyAlgorithm: "RSA 3072",
        isTrustAnchor: false,
      },

      {
        publicKeyAlgorithm: "RSA 3072",
        signatureAlgorithm: "sha256WithRSAEncryption",
        issuerPublicKeyAlgorithm: "RSA 4096",
        isTrustAnchor: false,
      },

      {
        publicKeyAlgorithm: "RSA 4096",
        signatureAlgorithm: "sha256WithRSAEncryption",
        issuerPublicKeyAlgorithm: "RSA 4096",
        isTrustAnchor: true,
      },

    ],

    chainComplete: true,

    trustValidated: true,

    identityValidated: true,

  };

}


function createECDSAAuthentication():
  PQCAuthenticationMetadata {

  return {

    certificateChain: [

      {
        publicKeyAlgorithm: "ECDSA P-256",
        signatureAlgorithm: ecdsaSignature,
        issuerPublicKeyAlgorithm: "ECDSA P-256",
        isTrustAnchor: false,
      },

      {
        publicKeyAlgorithm: "ECDSA P-256",
        signatureAlgorithm: ecdsaSignature,
        issuerPublicKeyAlgorithm: "ECDSA P-256",
        isTrustAnchor: false,
      },

      {
        publicKeyAlgorithm: "ECDSA P-256",
        signatureAlgorithm: ecdsaSignature,
        issuerPublicKeyAlgorithm: "ECDSA P-256",
        isTrustAnchor: true,
      },

    ],

    chainComplete: true,

    trustValidated: true,

    identityValidated: true,

  };

}


function createMixedAuthentication():
  PQCAuthenticationMetadata {

  const authentication =
    createRSAAuthentication();

  authentication.certificateChain![0] = {

    publicKeyAlgorithm: "ML-DSA-65",

    signatureAlgorithm: "sha256WithRSAEncryption",

    issuerPublicKeyAlgorithm: "RSA 3072",

    isTrustAnchor: false,

  };

  return authentication;

}


function createPQCAuthentication():
  PQCAuthenticationMetadata {

  return {

    certificateChain: [

      {
        publicKeyAlgorithm: "ML-DSA-65",
        signatureAlgorithm: "ML-DSA-65",
        issuerPublicKeyAlgorithm: "ML-DSA-65",
        isTrustAnchor: false,
      },

      {
        publicKeyAlgorithm: "ML-DSA-65",
        signatureAlgorithm: "ML-DSA-87",
        issuerPublicKeyAlgorithm: "ML-DSA-87",
        isTrustAnchor: false,
      },

      {
        publicKeyAlgorithm: "ML-DSA-87",
        signatureAlgorithm: "ML-DSA-87",
        issuerPublicKeyAlgorithm: "ML-DSA-87",
        isTrustAnchor: true,
      },

    ],

    chainComplete: true,

    trustValidated: true,

    identityValidated: true,

  };

}


function createUnknownAuthentication():
  PQCAuthenticationMetadata {

  return {

    certificateChain: null,

    chainComplete: null,

    trustValidated: null,

    identityValidated: null,

  };

}


// ==========================================
// 4. Base Scenario Factory
// ==========================================

function createScenario(
  id: string,
  title: string,
  description: string
): PQCScenario {

  return {

    id,

    title,

    description,

    source: "SIMULATED",

    clientCapabilities: createCapabilities(),

    serverCapabilities: createCapabilities(),

    negotiation: {

      protocol: "TLS 1.3",

      cipherSuite: "TLS_AES_256_GCM_SHA384",

      selectedGroup: classicalGroup,

      serverSignatureScheme: rsaSignature,

      clientSignatureScheme: null,

      helloRetryCount: 0,

      handshakeCompleted: true,

    },

    serverAuthentication:
      createRSAAuthentication(),

    clientAuthentication: null,

    clientAuthenticationPolicy: "NOT_REQUESTED",

  };

}


// ==========================================
// 5. Scenario Configuration Helpers
// ==========================================

function enableHybrid(
  scenario: PQCScenario
): void {

  scenario.clientCapabilities.supportedGroups = [
    hybridGroup,
    classicalGroup,
  ];

  scenario.serverCapabilities.supportedGroups = [
    hybridGroup,
    classicalGroup,
  ];

  scenario.negotiation.selectedGroup =
    hybridGroup;

}


function enableECDSA(
  scenario: PQCScenario
): void {

  scenario.negotiation.serverSignatureScheme =
    ecdsaSignature;

  scenario.serverAuthentication =
    createECDSAAuthentication();

}


function enablePQCSignatures(
  scenario: PQCScenario
): void {

  for (const endpoint of [
    scenario.clientCapabilities,
    scenario.serverCapabilities,
  ]) {

    endpoint.signatureAlgorithms = [
      pqcSignature,
      rsaSignature,
      ecdsaSignature,
    ];

    endpoint.certificateSignatureAlgorithms = [
      "ML-DSA-65",
      "ML-DSA-87",
      rsaSignature,
      ecdsaSignature,
    ];

  }

  scenario.negotiation.serverSignatureScheme =
    pqcSignature;

}


function enableClassicalMutualTLS(
  scenario: PQCScenario
): void {

  scenario.clientAuthenticationPolicy =
    "REQUIRED";

  scenario.clientAuthentication =
    createRSAAuthentication();

  scenario.negotiation.clientSignatureScheme =
    rsaSignature;

}


function enablePQCMutualTLS(
  scenario: PQCScenario
): void {

  scenario.clientAuthenticationPolicy =
    "REQUIRED";

  scenario.clientAuthentication =
    createPQCAuthentication();

  scenario.negotiation.clientSignatureScheme =
    pqcSignature;

}


// ==========================================
// 6. Classical TLS Scenarios
// ==========================================

const classicalRSA = createScenario(

  "pqc-01-classical-rsa",

  "Classical TLS with RSA",

  "TLS 1.3 with classical key establishment and RSA authentication."

);


const classicalECDSA = createScenario(

  "pqc-02-classical-ecdsa",

  "Classical TLS with ECDSA",

  "TLS 1.3 with classical key establishment and ECDSA authentication."

);

enableECDSA(classicalECDSA);


// ==========================================
// 7. Hybrid TLS Scenarios
// ==========================================

const hybridRSA = createScenario(

  "pqc-03-hybrid-rsa",

  "Hybrid TLS with RSA",

  "Hybrid key establishment with classical RSA authentication and certificate infrastructure."

);

enableHybrid(hybridRSA);


const hybridECDSA = createScenario(

  "pqc-04-hybrid-ecdsa",

  "Hybrid TLS with ECDSA",

  "Hybrid key establishment with classical ECDSA authentication."

);

enableHybrid(hybridECDSA);

enableECDSA(hybridECDSA);


const hybridMixed = createScenario(

  "pqc-05-hybrid-mixed-pki",

  "Hybrid TLS with ML-DSA Authentication",

  "Conceptual hybrid TLS with ML-DSA handshake authentication and a classical issuing certificate chain."

);

enableHybrid(hybridMixed);

enablePQCSignatures(hybridMixed);

hybridMixed.serverAuthentication =
  createMixedAuthentication();


// ==========================================
// 8. PQC Certificate Infrastructure
// ==========================================

const hybridPQC = createScenario(

  "pqc-06-hybrid-pqc-pki",

  "Hybrid TLS with PQC Certificate Chain",

  "Conceptual hybrid key establishment with ML-DSA authentication and post-quantum certificate chain metadata."

);

enableHybrid(hybridPQC);

enablePQCSignatures(hybridPQC);

hybridPQC.serverAuthentication =
  createPQCAuthentication();


const purePQC = createScenario(

  "pqc-07-pure-pqc",

  "Pure PQC TLS - Conceptual",

  "Conceptual standalone ML-KEM key establishment and ML-DSA authentication. Implementation compatibility is not established."

);

enablePQCSignatures(purePQC);

purePQC.clientCapabilities.supportedGroups = [
  pqcGroup,
];

purePQC.serverCapabilities.supportedGroups = [
  pqcGroup,
];

purePQC.negotiation.selectedGroup =
  pqcGroup;

purePQC.serverAuthentication =
  createPQCAuthentication();


// ==========================================
// 9. Mutual TLS Scenarios
// ==========================================

const hybridClassicalMTLS = createScenario(

  "pqc-08-hybrid-classical-mtls",

  "Hybrid Mutual TLS with Classical Authentication",

  "Hybrid key establishment with classical server and client certificate authentication."

);

enableHybrid(hybridClassicalMTLS);

enableClassicalMutualTLS(hybridClassicalMTLS);


const hybridPQCMTLS = createScenario(

  "pqc-09-hybrid-pqc-mtls",

  "Hybrid Mutual TLS with PQC Authentication",

  "Conceptual hybrid key establishment with ML-DSA authentication and PQC certificate chains on both endpoints."

);

enableHybrid(hybridPQCMTLS);

enablePQCSignatures(hybridPQCMTLS);

enablePQCMutualTLS(hybridPQCMTLS);

hybridPQCMTLS.serverAuthentication =
  createPQCAuthentication();


// ==========================================
// 10. Classical Selection Scenario
// ==========================================

const classicalFallback = createScenario(

  "pqc-10-classical-fallback",

  "Classical Selection Despite Hybrid Capability",

  "Both endpoints report hybrid capability, but the selected group is classical. The reason for selection is unknown."

);

enableHybrid(classicalFallback);

classicalFallback.negotiation.selectedGroup =
  classicalGroup;


// ==========================================
// 11. Incomplete Evidence Scenario
// ==========================================

const incompleteMetadata = createScenario(

  "pqc-11-incomplete-metadata",

  "Incomplete Negotiation Metadata",

  "Hybrid capability is reported, but the negotiated group, authentication and handshake completion are unknown."

);

enableHybrid(incompleteMetadata);

incompleteMetadata.negotiation.selectedGroup =
  null;

incompleteMetadata.negotiation.serverSignatureScheme =
  null;

incompleteMetadata.negotiation.handshakeCompleted =
  null;

incompleteMetadata.negotiation.helloRetryCount =
  null;

incompleteMetadata.serverAuthentication =
  createUnknownAuthentication();


// ==========================================
// 12. Contradictory Evidence Scenario
// ==========================================

const contradictoryMetadata = createScenario(

  "pqc-12-contradictory-metadata",

  "Contradictory Negotiation Metadata",

  "A hybrid group is reported as selected even though the client capability metadata does not include that group."

);

enableHybrid(contradictoryMetadata);

contradictoryMetadata.clientCapabilities.supportedGroups = [
  classicalGroup,
];


// ==========================================
// 13. Consolidated Scenario Registry
// ==========================================

const scenarios: PQCScenario[] = [

  classicalRSA,

  classicalECDSA,

  hybridRSA,

  hybridECDSA,

  hybridMixed,

  hybridPQC,

  purePQC,

  hybridClassicalMTLS,

  hybridPQCMTLS,

  classicalFallback,

  incompleteMetadata,

  contradictoryMetadata,

];


export const DEFAULT_PQC_SCENARIO_ID =
  "pqc-03-hybrid-rsa";


// ==========================================
// 14. Public Registry Functions
// ==========================================

export function getPQCScenarios():
  PQCScenario[] {

  return structuredClone(scenarios);

}


export function getPQCScenario(
  id: string
): PQCScenario | undefined {

  const scenario = scenarios.find(
    item => item.id === id
  );

  return scenario
    ? structuredClone(scenario)
    : undefined;

}


export function getDefaultPQCScenario():
  PQCScenario {

  const scenario = getPQCScenario(
    DEFAULT_PQC_SCENARIO_ID
  );

  if (!scenario) {

    throw new Error(
      "Default PQC scenario is missing."
    );

  }

  return scenario;

}
