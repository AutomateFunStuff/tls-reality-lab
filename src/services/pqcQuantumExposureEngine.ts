import type {
  PQCScenario,
} from "../types/pqcIntelligence";

import {
  assessPQCKeyEstablishment,
} from "./pqcKeyEstablishmentEngine";

import {
  assessPQCServerAuthentication,
  assessPQCClientAuthentication,
} from "./pqcHandshakeAuthenticationEngine";

import {
  assessPQCServerCertificateChain,
  assessPQCClientCertificateChain,
} from "./pqcCertificateChainEngine";


// ==========================================
// 1. Quantum Exposure Data Models
// ==========================================

export type QuantumConfidentialityExposure =
  | "POTENTIAL_EXPOSURE"
  | "CONDITIONALLY_MITIGATED_BY_HYBRID"
  | "CONDITIONALLY_MITIGATED_BY_PQC"
  | "UNKNOWN";

export type QuantumAuthenticationExposure =
  | "CLASSICAL_DEPENDENCY"
  | "MIXED_DEPENDENCY"
  | "CONDITIONALLY_PQC_READY"
  | "UNKNOWN"
  | "NOT_APPLICABLE";

type KeyResult = ReturnType<
  typeof assessPQCKeyEstablishment
>;

type AuthenticationResult = ReturnType<
  typeof assessPQCServerAuthentication
>;

type ChainResult = ReturnType<
  typeof assessPQCServerCertificateChain
>;

export interface QuantumConfidentialityResult {

  exposure: QuantumConfidentialityExposure;

  selectedGroup: string | null;

  keyEstablishmentReadiness:
    KeyResult["readiness"];

  classicalSelectionWarning: boolean;

  description: string;

}

export interface QuantumAuthenticationResult {

  endpoint: "SERVER" | "CLIENT";

  exposure: QuantumAuthenticationExposure;

  reportedClassicalDependency: boolean;

  reportedPostQuantumDependency: boolean;

  handshakeReadiness:
    AuthenticationResult["readiness"];

  certificateChainReadiness:
    ChainResult["readiness"];

  description: string;

}

export interface PQCQuantumExposureResult {

  scenarioId: string;

  confidentiality: QuantumConfidentialityResult;

  serverAuthentication: QuantumAuthenticationResult;

  clientAuthentication: QuantumAuthenticationResult;

  limitations: string[];

  references: {
    title: string;
    url: string;
  }[];

}


// ==========================================
// 2. Confidentiality Exposure
// ==========================================

export function classifyQuantumConfidentiality(
  readiness: KeyResult["readiness"]
): QuantumConfidentialityExposure {

  switch (readiness) {

    case "CLASSICAL_ONLY":

      return "POTENTIAL_EXPOSURE";

    case "HYBRID_READY":

      return "CONDITIONALLY_MITIGATED_BY_HYBRID";

    case "POST_QUANTUM_READY":

      return "CONDITIONALLY_MITIGATED_BY_PQC";

    default:

      return "UNKNOWN";

  }

}

export function assessQuantumConfidentiality(
  scenario: PQCScenario
): QuantumConfidentialityResult {

  const assessment =
    assessPQCKeyEstablishment(scenario);

  const exposure =
    classifyQuantumConfidentiality(
      assessment.readiness
    );

  const descriptions:
    Record<QuantumConfidentialityExposure, string> = {

    POTENTIAL_EXPOSURE:

      "The validated simulation uses classical key establishment. Previously captured traffic could face future confidentiality exposure if the underlying classical assumptions are broken.",

    CONDITIONALLY_MITIGATED_BY_HYBRID:

      "The simulation reports consistent hybrid key establishment. Quantum confidentiality exposure is conditionally mitigated, subject to algorithm and implementation security.",

    CONDITIONALLY_MITIGATED_BY_PQC:

      "The simulation reports consistent post-quantum key establishment. Quantum confidentiality exposure is conditionally mitigated, subject to algorithm and implementation security.",

    UNKNOWN:

      "Available negotiation metadata does not establish a supported quantum confidentiality classification.",

  };

  return {

    exposure,

    selectedGroup:
      assessment.selectedGroup,

    keyEstablishmentReadiness:
      assessment.readiness,

    classicalSelectionWarning:
      assessment.findings.some(
        item =>
          item.id === "pqc-classical-selection" &&
          item.status === "WARNING"
      ),

    description:
      descriptions[exposure],

  };

}


// ==========================================
// 3. Authentication Dependency Assessment
// ==========================================

export function classifyQuantumAuthentication(
  authentication: AuthenticationResult,
  chain: ChainResult
): QuantumAuthenticationExposure {

  if (

    authentication.endpoint !== chain.endpoint

  ) {

    return "UNKNOWN";

  }

  if (

    authentication.readiness === "NOT_APPLICABLE" &&

    chain.readiness === "NOT_APPLICABLE"

  ) {

    return "NOT_APPLICABLE";

  }

  if (

    authentication.readiness === "NOT_APPLICABLE" ||

    chain.readiness === "NOT_APPLICABLE"

  ) {

    return "UNKNOWN";

  }

  if (

    authentication.findings.some(
      item => item.status === "FAIL"
    ) ||

    chain.findings.some(
      item => item.status === "FAIL"
    )

  ) {

    return "UNKNOWN";

  }

  if (chain.readiness === "UNKNOWN") {

    return "UNKNOWN";

  }

  const signatureClass =
    authentication.reportedClassification;

  if (

    signatureClass !== "CLASSICAL" &&

    signatureClass !== "POST_QUANTUM"

  ) {

    return "UNKNOWN";

  }

  if (

    authentication.compatibility !== "MATCHED" &&

    authentication.compatibility !== "CONDITIONAL"

  ) {

    return "UNKNOWN";

  }

  const hasClassical =

    signatureClass === "CLASSICAL" ||

    chain.classicalDependencies > 0;

  const hasPQC =

    signatureClass === "POST_QUANTUM" ||

    chain.postQuantumDependencies > 0;

  if (hasClassical && hasPQC) {

    return "MIXED_DEPENDENCY";

  }

  if (hasClassical) {

    return "CLASSICAL_DEPENDENCY";

  }

  if (

    authentication.readiness ===
      "POST_QUANTUM_READY" &&

    chain.readiness ===
      "POST_QUANTUM_READY"

  ) {

    return "CONDITIONALLY_PQC_READY";

  }

  return "UNKNOWN";

}


// ==========================================
// 4. Endpoint Authentication Exposure
// ==========================================

export function assessQuantumAuthentication(
  scenario: PQCScenario,
  endpoint: "SERVER" | "CLIENT"
): QuantumAuthenticationResult {

  const authentication =
    endpoint === "SERVER"
      ? assessPQCServerAuthentication(scenario)
      : assessPQCClientAuthentication(scenario);

  const chain =
    endpoint === "SERVER"
      ? assessPQCServerCertificateChain(scenario)
      : assessPQCClientCertificateChain(scenario);

  const exposure =
    classifyQuantumAuthentication(
      authentication,
      chain
    );

  const descriptions:
    Record<QuantumAuthenticationExposure, string> = {

    CLASSICAL_DEPENDENCY:

      "Reported authentication and certificate metadata retain classical algorithm dependencies. This classification does not establish successful authentication.",

    MIXED_DEPENDENCY:

      "Reported authentication and certificate metadata contain both classical and post-quantum dependencies.",

    CONDITIONALLY_PQC_READY:

      "Both handshake authentication and certificate chain assessments support post-quantum readiness within the modeled metadata.",

    UNKNOWN:

      "Authentication exposure cannot be fully established from the available metadata.",

    NOT_APPLICABLE:

      "Client authentication was not requested in this simulation.",

  };

  return {

    endpoint,

    exposure,

    reportedClassicalDependency:

      authentication.reportedClassification ===
        "CLASSICAL" ||

      chain.classicalDependencies > 0,

    reportedPostQuantumDependency:

      authentication.reportedClassification ===
        "POST_QUANTUM" ||

      chain.postQuantumDependencies > 0,

    handshakeReadiness:
      authentication.readiness,

    certificateChainReadiness:
      chain.readiness,

    description:
      descriptions[exposure],

  };

}


// ==========================================
// 5. Consolidated Quantum Exposure
// ==========================================

export function assessPQCQuantumExposure(
  scenario: PQCScenario
): PQCQuantumExposureResult {

  return {

    scenarioId: scenario.id,

    confidentiality:
      assessQuantumConfidentiality(scenario),

    serverAuthentication:
      assessQuantumAuthentication(
        scenario,
        "SERVER"
      ),

    clientAuthentication:
      assessQuantumAuthentication(
        scenario,
        "CLIENT"
      ),

    limitations: [

      "Assessment uses simulated metadata only.",

      "No traffic capture or cryptographic operations are performed.",

      "No prediction is made about the arrival of cryptographically relevant quantum computers.",

      "Conditional mitigation is not a guarantee of confidentiality.",

      "Certificate authentication and confidentiality exposure are independent assessment dimensions.",

      "Algorithm dependencies do not establish successful endpoint authentication.",

      "Data sensitivity and required confidentiality lifetime are not modeled.",

      "Implementation vulnerabilities and endpoint compromise are outside the assessment scope.",

    ],

    references: [

      {
        title: "NIST Post-Quantum Cryptography",
        url: "https://csrc.nist.gov/projects/post-quantum-cryptography",
      },

      {
        title: "NIST FIPS 203 - ML-KEM",
        url: "https://csrc.nist.gov/pubs/fips/203/final",
      },

      {
        title: "NIST FIPS 204 - ML-DSA",
        url: "https://csrc.nist.gov/pubs/fips/204/final",
      },

      {
        title: "RFC 8446 - TLS 1.3",
        url: "https://www.rfc-editor.org/rfc/rfc8446",
      },

    ],

  };

}
