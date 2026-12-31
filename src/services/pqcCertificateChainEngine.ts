import type {
  PQCScenario,
  PQCFinding,
  PQCEvidence,
  PQCClassification,
  PQCReadinessStatus,
  PQCAuthenticationMetadata,
} from "../types/pqcIntelligence";

import {
  classifyCertificatePublicKey,
  classifyCertificateSignature,
} from "./pqcCertificateAlgorithmEngine";

import {
  findPQCAlgorithm,
  normalizePQCAlgorithmName,
} from "../data/pqcAlgorithms";

export type ChainEndpoint =
  | "SERVER"
  | "CLIENT";

export interface PQCChainCertificateResult {
  position: number;
  role: "LEAF" | "INTERMEDIATE" | "TRUST_ANCHOR";
  publicKeyAlgorithm: string | null;
  signatureAlgorithm: string | null;
  issuerPublicKeyAlgorithm: string | null;
  publicKeyClassification: PQCClassification;
  signatureClassification: PQCClassification;
  signatureApplicable: boolean;
}

export interface PQCCertificateChainResult {
  endpoint: ChainEndpoint;
  readiness: PQCReadinessStatus | "NOT_APPLICABLE";
  certificates: PQCChainCertificateResult[];
  classicalDependencies: number;
  postQuantumDependencies: number;
  unknownDependencies: number;
  findings: PQCFinding[];
  limitations: string[];
}

function finding(
  endpoint: ChainEndpoint,
  id: string,
  title: string,
  status: PQCFinding["status"],
  description: string,
  evidence: PQCEvidence[] = []
): PQCFinding {

  return {
    id: `${endpoint.toLowerCase()}-chain-${id}`,
    title,
    category: "CERTIFICATE_CHAIN",
    status,
    severity:
      status === "FAIL"
        ? "HIGH"
        : status === "WARNING"
          ? "MEDIUM"
          : "INFO",
    confidence:
      status === "UNKNOWN" ||
      status === "NOT_APPLICABLE"
        ? "UNKNOWN"
        : "HIGH",
    description,
    evidence,
    references: [
      {
        title: "RFC 5280 - PKIX Certificate Profile",
        url: "https://www.rfc-editor.org/rfc/rfc5280",
        section: "6",
      },
      {
        title: "NIST FIPS 204 - ML-DSA",
        url: "https://csrc.nist.gov/pubs/fips/204/final",
      },
      {
        title: "NIST FIPS 205 - SLH-DSA",
        url: "https://csrc.nist.gov/pubs/fips/205/final",
      },
    ],
  };
}


// ==========================================
// 1. Certificate Metadata Classification
// ==========================================

export function classifyPQCChainCertificates(
  authentication: PQCAuthenticationMetadata
): PQCChainCertificateResult[] {

  return (
    authentication.certificateChain ?? []
  ).map((certificate, index) => {

    const isAnchor =
      certificate.isTrustAnchor === true;

    return {
      position: index,
      role:
        isAnchor
          ? "TRUST_ANCHOR"
          : index === 0
            ? "LEAF"
            : "INTERMEDIATE",

      publicKeyAlgorithm:
        certificate.publicKeyAlgorithm,

      signatureAlgorithm:
        certificate.signatureAlgorithm,

      issuerPublicKeyAlgorithm:
        certificate.issuerPublicKeyAlgorithm,

      publicKeyClassification:
        classifyCertificatePublicKey(
          certificate.publicKeyAlgorithm
        ).classification,

      signatureClassification:
        isAnchor
          ? "UNKNOWN"
          : classifyCertificateSignature(
              certificate.signatureAlgorithm
            ),

      signatureApplicable: !isAnchor,
    };
  });
}


// ==========================================
// 2. Chain Structure Validation
// ==========================================

export function assessPQCChainStructure(
  authentication: PQCAuthenticationMetadata,
  endpoint: ChainEndpoint
): PQCFinding {

  const chain =
    authentication.certificateChain;

  if (chain === null) {
    return finding(
      endpoint,
      "structure",
      "Certificate chain structure",
      "UNKNOWN",
      "Certificate chain metadata is unavailable."
    );
  }

  if (chain.length === 0) {
    return finding(
      endpoint,
      "structure",
      "Certificate chain structure",
      "FAIL",
      "The reported certificate chain is empty."
    );
  }

  const anchorPositions = chain.flatMap(
    (certificate, index) =>
      certificate.isTrustAnchor === true
        ? [index]
        : []
  );

  if (
    anchorPositions.length > 1 ||
    anchorPositions.some(
      index => index !== chain.length - 1
    )
  ) {
    return finding(
      endpoint,
      "structure",
      "Certificate chain structure",
      "FAIL",
      "Trust-anchor placement contradicts the modeled leaf-to-anchor chain."
    );
  }

  if (
    chain.some(
      certificate =>
        certificate.isTrustAnchor === null
    ) ||
    authentication.chainComplete === null
  ) {
    return finding(
      endpoint,
      "structure",
      "Certificate chain structure",
      "UNKNOWN",
      "Chain completeness or trust-anchor metadata is unknown."
    );
  }

  if (
    authentication.chainComplete === false ||
    anchorPositions.length === 0
  ) {
    return finding(
      endpoint,
      "structure",
      "Certificate chain structure",
      "UNKNOWN",
      "A complete path to a reported trust anchor is not established."
    );
  }

  return finding(
    endpoint,
    "structure",
    "Certificate chain structure",
    "PASS",
    "The reported chain has a complete leaf-to-anchor structure."
  );
}


// ==========================================
// 3. Issuer Public Key Consistency
// ==========================================

export function assessPQCIssuerConsistency(
  authentication: PQCAuthenticationMetadata,
  endpoint: ChainEndpoint
): PQCFinding {

  const chain =
    authentication.certificateChain;

  if (!chain?.length) {
    return finding(
      endpoint,
      "issuer-consistency",
      "Issuer public-key consistency",
      "UNKNOWN",
      "Issuer relationships cannot be assessed."
    );
  }

  const evidence: PQCEvidence[] = [];

  for (
    let index = 0;
    index < chain.length - 1;
    index++
  ) {

    const child = chain[index];

    const issuer = chain[index + 1];

    const reported = classifyCertificatePublicKey(
      child.issuerPublicKeyAlgorithm
    );

    const actual = classifyCertificatePublicKey(
      issuer.publicKeyAlgorithm
    );

    let status: PQCEvidence["status"] =
      "INCONCLUSIVE";

    if (reported.recognized && actual.recognized) {

      if (
        reported.family !== actual.family ||
        reported.parameterSet !== actual.parameterSet
      ) {

        status = "CONTRADICTS";

      } else if (
        reported.family === "RSA" &&
        (
          reported.keySize === null ||
          actual.keySize === null
        )
      ) {

        status = "INCONCLUSIVE";

      } else if (
        reported.keySize !== actual.keySize
      ) {

        status = "CONTRADICTS";

      } else {

        status = "SUPPORTS";

      }
    }

    evidence.push({
      id:
        `${endpoint.toLowerCase()}-issuer-${index}`,
      source: "CERTIFICATE_METADATA",
      status,
      description:
        `Certificate ${index} issuer algorithm compared with certificate ${index + 1} public-key metadata.`,
      reportedValue:
        `${child.issuerPublicKeyAlgorithm ?? "Unknown"} / ${issuer.publicKeyAlgorithm ?? "Unknown"}`,
    });
  }

  const contradicted = evidence.some(
    item => item.status === "CONTRADICTS"
  );

  const unknown = evidence.some(
    item => item.status === "INCONCLUSIVE"
  );

  return finding(
    endpoint,
    "issuer-consistency",
    "Issuer public-key consistency",
    contradicted
      ? "FAIL"
      : unknown
        ? "UNKNOWN"
        : evidence.length === 0
          ? "NOT_APPLICABLE"
          : "PASS",
    contradicted
      ? "Reported issuer public-key metadata contradicts the next certificate."
      : unknown
        ? "Issuer public-key consistency cannot be fully established."
        : "No issuer algorithm contradiction was identified.",
    evidence
  );
}


// ==========================================
// 4. Certificate Signature Compatibility
// ==========================================

export function assessPQCChainSignatures(
  authentication: PQCAuthenticationMetadata,
  endpoint: ChainEndpoint
): PQCFinding {

  const chain =
    authentication.certificateChain;

  if (!chain?.length) {
    return finding(
      endpoint,
      "signature-consistency",
      "Certificate signature compatibility",
      "UNKNOWN",
      "Certificate signature metadata is unavailable."
    );
  }

  const evidence: PQCEvidence[] = [];

  for (const [index, certificate] of chain.entries()) {

    if (certificate.isTrustAnchor === true) {
      continue;
    }

    const issuer = classifyCertificatePublicKey(
      certificate.issuerPublicKeyAlgorithm
    );

    const signatureName =
      normalizePQCAlgorithmName(
        certificate.signatureAlgorithm ?? ""
      );

    const signature = findPQCAlgorithm(
      signatureName,
      "DIGITAL_SIGNATURE"
    );

    let signatureFamily =
      signature?.family ?? "UNKNOWN";

    if (
      [
        "sha256withrsaencryption",
        "sha384withrsaencryption",
        "sha512withrsaencryption",
      ].includes(signatureName)
    ) {
      signatureFamily = "RSA";
    }

    if (
      [
        "ecdsa-with-sha256",
        "ecdsa-with-sha384",
        "ecdsa-with-sha512",
      ].includes(signatureName)
    ) {
      signatureFamily = "ECDSA";
    }

    let status: PQCEvidence["status"] =
      "INCONCLUSIVE";

    if (
      issuer.recognized &&
      signatureFamily !== "UNKNOWN"
    ) {

      if (issuer.family !== signatureFamily) {

        status = "CONTRADICTS";

      } else if (
        issuer.family === "ML_DSA" ||
        issuer.family === "SLH_DSA"
      ) {

        status =
          issuer.parameterSet === signature?.name
            ? "SUPPORTS"
            : "CONTRADICTS";

      } else if (issuer.family === "EDDSA") {

        status =
          issuer.parameterSet?.toLowerCase()
            === signature?.name.toLowerCase()
              ? "SUPPORTS"
              : "CONTRADICTS";

      } else {

        // Family-level consistency only.
        // Full signature parameter validation
        // is outside this metadata assessment.

        status = "SUPPORTS";

      }
    }

    evidence.push({
      id:
        `${endpoint.toLowerCase()}-certificate-signature-${index}`,
      source: "CERTIFICATE_METADATA",
      status,
      description:
        `Certificate ${index} signature compared with its reported issuer algorithm.`,
      reportedValue:
        `${certificate.signatureAlgorithm ?? "Unknown"} / ${certificate.issuerPublicKeyAlgorithm ?? "Unknown"}`,
    });
  }

  const contradicted = evidence.some(
    item => item.status === "CONTRADICTS"
  );

  const unknown = evidence.some(
    item => item.status === "INCONCLUSIVE"
  );

  return finding(
    endpoint,
    "signature-consistency",
    "Certificate signature compatibility",
    contradicted
      ? "FAIL"
      : unknown
        ? "UNKNOWN"
        : evidence.length === 0
          ? "NOT_APPLICABLE"
          : "PASS",
    contradicted
      ? "A certificate signature contradicts its reported issuer algorithm."
      : unknown
        ? "Certificate signature compatibility is incomplete."
        : "No modeled signature algorithm contradiction was identified.",
    evidence
  );
}


// ==========================================
// 5. Reported Trust and Identity
// ==========================================

export function assessPQCChainTrust(
  authentication: PQCAuthenticationMetadata,
  endpoint: ChainEndpoint
): PQCFinding {

  const trust =
    authentication.trustValidated;

  return finding(
    endpoint,
    "trust",
    "Reported certificate trust",
    trust === true
      ? "PASS"
      : trust === false
        ? "FAIL"
        : "UNKNOWN",
    trust === true
      ? "The simulation reports successful trust validation."
      : trust === false
        ? "The simulation reports failed trust validation."
        : "Trust validation status is unknown."
  );
}

export function assessPQCChainIdentity(
  authentication: PQCAuthenticationMetadata,
  endpoint: ChainEndpoint
): PQCFinding {

  const identity =
    authentication.identityValidated;

  return finding(
    endpoint,
    "identity",
    "Reported certificate identity validation",
    identity === true
      ? "PASS"
      : identity === false
        ? "FAIL"
        : "UNKNOWN",
    identity === true
      ? "The simulation reports successful identity validation."
      : identity === false
        ? "The simulation reports failed identity validation."
        : "Identity validation status is unknown."
  );
}


// ==========================================
// 6. Consolidated Chain Assessment
// ==========================================

export function assessPQCCertificateChain(
  scenario: PQCScenario,
  endpoint: ChainEndpoint
): PQCCertificateChainResult {

  const authentication =
    endpoint === "SERVER"
      ? scenario.serverAuthentication
      : scenario.clientAuthentication;

  const result: PQCCertificateChainResult = {
    endpoint,
    readiness: "UNKNOWN",
    certificates: [],
    classicalDependencies: 0,
    postQuantumDependencies: 0,
    unknownDependencies: 0,
    findings: [],
    limitations: [
      "Assessment uses simulated certificate metadata only.",
      "No actual certificate path or signature verification is performed.",
      "Issuer algorithm matching does not establish issuer identity.",
      "RSA and ECDSA signature parameters are not fully validated.",
      "Trust-anchor self-signatures are excluded from path signature classification.",
      "Certificate validity, revocation and authorization require separate assessment.",
      "Algorithm readiness does not establish TLS implementation compatibility.",
    ],
  };

  if (endpoint === "CLIENT") {

    const policy =
      scenario.clientAuthenticationPolicy;

    const hasMetadata =
      authentication !== null ||
      scenario.negotiation.clientSignatureScheme !== null;

    if (
      policy === "NOT_REQUESTED" &&
      !hasMetadata
    ) {

      result.readiness = "NOT_APPLICABLE";

      result.findings.push(
        finding(
          endpoint,
          "policy",
          "Client certificate policy",
          "NOT_APPLICABLE",
          "Client authentication was not requested."
        )
      );

      return result;
    }

    if (
      policy === "NOT_REQUESTED" &&
      hasMetadata
    ) {

      result.findings.push(
        finding(
          endpoint,
          "policy",
          "Client certificate policy",
          "FAIL",
          "Client authentication metadata contradicts the reported policy."
        )
      );

      return result;
    }

    if (policy === "UNKNOWN") {

      result.findings.push(
        finding(
          endpoint,
          "policy",
          "Client certificate policy",
          "UNKNOWN",
          "Client authentication policy is unknown."
        )
      );

      return result;
    }
  }

  if (authentication === null) {

    result.findings.push(
      finding(
        endpoint,
        "metadata",
        "Certificate chain metadata",
        "UNKNOWN",
        "Authentication certificate metadata is unavailable."
      )
    );

    return result;
  }

  result.certificates =
    classifyPQCChainCertificates(authentication);

  for (const certificate of result.certificates) {

    const classifications = [
      certificate.publicKeyClassification,
    ];

    if (certificate.signatureApplicable) {
      classifications.push(
        certificate.signatureClassification
      );
    }

    for (const classification of classifications) {

      if (classification === "CLASSICAL") {
        result.classicalDependencies++;
      } else if (
        classification === "POST_QUANTUM"
      ) {
        result.postQuantumDependencies++;
      } else {
        result.unknownDependencies++;
      }
    }
  }

  const requiredFindings = [

    assessPQCChainStructure(
      authentication,
      endpoint
    ),

    assessPQCIssuerConsistency(
      authentication,
      endpoint
    ),

    assessPQCChainSignatures(
      authentication,
      endpoint
    ),

    assessPQCChainTrust(
      authentication,
      endpoint
    ),

    assessPQCChainIdentity(
      authentication,
      endpoint
    ),

  ];

  result.findings = [...requiredFindings];

  const validated =
    requiredFindings.every(
      item =>
        item.status === "PASS" ||
        item.status === "NOT_APPLICABLE"
    ) &&
    result.certificates.length > 0 &&
    result.unknownDependencies === 0;

  if (validated) {

    if (
      result.classicalDependencies > 0 &&
      result.postQuantumDependencies > 0
    ) {

      result.readiness = "PARTIALLY_READY";

    } else if (
      result.classicalDependencies > 0
    ) {

      result.readiness = "CLASSICAL_ONLY";

    } else if (
      result.postQuantumDependencies > 0
    ) {

      result.readiness = "POST_QUANTUM_READY";

    }
  }

  result.findings.push(
    finding(
      endpoint,
      "readiness",
      "Certificate chain PQC readiness",
      result.readiness === "UNKNOWN"
        ? "UNKNOWN"
        : result.readiness === "POST_QUANTUM_READY"
          ? "PASS"
          : "WARNING",
      result.readiness === "POST_QUANTUM_READY"
        ? "The reported certificate path contains only recognized post-quantum algorithm dependencies."
        : result.readiness === "PARTIALLY_READY"
          ? "The certificate path contains both classical and post-quantum dependencies."
          : result.readiness === "CLASSICAL_ONLY"
            ? "The certificate path contains classical algorithm dependencies."
            : "Certificate chain readiness cannot be established from the available metadata."
    )
  );

  return result;
}

export function assessPQCServerCertificateChain(
  scenario: PQCScenario
): PQCCertificateChainResult {

  return assessPQCCertificateChain(
    scenario,
    "SERVER"
  );
}

export function assessPQCClientCertificateChain(
  scenario: PQCScenario
): PQCCertificateChainResult {

  return assessPQCCertificateChain(
    scenario,
    "CLIENT"
  );
}
