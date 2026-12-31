import type {
  PQCScenario,
  PQCFinding,
  PQCEvidence,
  PQCReadinessStatus,
  PQCClassification,
} from "../types/pqcIntelligence";

import {
  findPQCAlgorithm,
  findPQCTLSBinding,
  normalizePQCAlgorithmName,
} from "../data/pqcAlgorithms";

import {
  classifyCertificatePublicKey,
} from "./pqcCertificateAlgorithmEngine";

export type AuthenticationEndpoint =
  | "SERVER"
  | "CLIENT";

export type SignatureCompatibility =
  | "MATCHED"
  | "MISMATCH"
  | "CONDITIONAL"
  | "UNKNOWN";

export interface PQCHandshakeAuthenticationResult {
  endpoint: AuthenticationEndpoint;
  publicKeyAlgorithm: string | null;
  signatureScheme: string | null;
  reportedClassification: PQCClassification;
  compatibility: SignatureCompatibility;
  readiness: PQCReadinessStatus | "NOT_APPLICABLE";
  findings: PQCFinding[];
  limitations: string[];
}

function finding(
  endpoint: AuthenticationEndpoint,
  id: string,
  title: string,
  status: PQCFinding["status"],
  description: string,
  evidence: PQCEvidence[] = []
): PQCFinding {
  return {
    id: `${endpoint.toLowerCase()}-${id}`,
    title,
    category:
      endpoint === "SERVER"
        ? "SERVER_AUTHENTICATION"
        : "CLIENT_AUTHENTICATION",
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
        : status === "WARNING"
          ? "MEDIUM"
          : "HIGH",
    description,
    evidence,
    references: [
      {
        title: "RFC 8446 - CertificateVerify",
        url: "https://www.rfc-editor.org/rfc/rfc8446",
        section: "4.4.3",
      },
      {
        title: "IANA TLS Parameters",
        url: "https://www.iana.org/assignments/tls-parameters/",
      },
    ],
  };
}

export function assessSignatureCompatibility(
  publicKeyAlgorithm: string | null,
  signatureScheme: string | null
): SignatureCompatibility {

  if (
    publicKeyAlgorithm === null ||
    signatureScheme === null
  ) {
    return "UNKNOWN";
  }

  const key = classifyCertificatePublicKey(
    publicKeyAlgorithm
  );

  const signature = findPQCAlgorithm(
    signatureScheme,
    "DIGITAL_SIGNATURE"
  );

  if (!key.recognized || !signature) {
    return "UNKNOWN";
  }

  if (key.family !== signature.family) {
    return "MISMATCH";
  }

  const normalized =
    normalizePQCAlgorithmName(signatureScheme);

  switch (key.family) {

    case "RSA":

      if (
        normalized.startsWith("rsa_pss_")
      ) {
        return "CONDITIONAL";
      }

      return "UNKNOWN";

    case "ECDSA": {

      const curves: Record<string, string> = {
        ecdsa_secp256r1_sha256: "P-256",
        ecdsa_secp384r1_sha384: "P-384",
      };

      if (!Object.hasOwn(curves, normalized)) {
        return "UNKNOWN";
      }

      return key.parameterSet === curves[normalized]
        ? "MATCHED"
        : "MISMATCH";
    }

    case "EDDSA":

      if (
        normalized !== "ed25519" &&
        normalized !== "ed448"
      ) {
        return "UNKNOWN";
      }

      return key.parameterSet?.toLowerCase()
        === normalized
          ? "MATCHED"
          : "MISMATCH";

    case "ML_DSA":
    case "SLH_DSA":

      return key.parameterSet === signature.name
        ? "MATCHED"
        : "MISMATCH";

    default:

      return "UNKNOWN";
  }
}

export function assessHandshakeSignatureBinding(
  scenario: PQCScenario,
  endpoint: AuthenticationEndpoint
): PQCFinding {

  const scheme = endpoint === "SERVER"
    ? scenario.negotiation.serverSignatureScheme
    : scenario.negotiation.clientSignatureScheme;

  const normalized =
    normalizePQCAlgorithmName(scheme ?? "");

  if (scenario.negotiation.protocol !== "TLS 1.3") {
    return finding(
      endpoint,
      "signature-binding",
      "TLS signature binding",
      "UNKNOWN",
      "Only TLS 1.3 authentication is assessed."
    );
  }

  if (normalized.startsWith("rsa_pkcs1_")) {
    return finding(
      endpoint,
      "signature-binding",
      "TLS signature binding",
      "FAIL",
      "RSA PKCS#1 v1.5 is not permitted for TLS 1.3 CertificateVerify."
    );
  }

  const binding = findPQCTLSBinding(
    normalized,
    "SIGNATURE_SCHEME"
  );

  const algorithm = findPQCAlgorithm(
    normalized,
    "DIGITAL_SIGNATURE"
  );

  const verified =
    binding !== undefined &&
    algorithm !== undefined &&
    binding.algorithmId === algorithm.id &&
    binding.standardizationStatus === "STANDARDIZED";

  return finding(
    endpoint,
    "signature-binding",
    "TLS signature binding",
    verified ? "PASS" : "UNKNOWN",
    verified
      ? "The signature has a standardized binding in the local TLS registry."
      : "The TLS signature binding is not established by the local registry."
  );
}

export function assessSignatureCapabilities(
  scenario: PQCScenario,
  endpoint: AuthenticationEndpoint
): PQCFinding {

  const scheme = endpoint === "SERVER"
    ? scenario.negotiation.serverSignatureScheme
    : scenario.negotiation.clientSignatureScheme;

  const evidence: PQCEvidence[] = [];

  for (const [name, capabilities] of [
    ["client", scenario.clientCapabilities],
    ["server", scenario.serverCapabilities],
  ] as const) {

    const algorithms =
      capabilities.signatureAlgorithms;

    const status =
      !scheme?.trim() || algorithms === null
        ? "INCONCLUSIVE"
        : algorithms.some(
            item =>
              normalizePQCAlgorithmName(item) ===
              normalizePQCAlgorithmName(scheme)
          )
          ? "SUPPORTS"
          : "CONTRADICTS";

    evidence.push({
      id: `${endpoint.toLowerCase()}-signature-${name}`,
      source:
        name === "client"
          ? "CLIENT_CAPABILITIES"
          : "SERVER_CAPABILITIES",
      status,
      description:
        `Reported ${name} signature capabilities.`,
      reportedValue:
        algorithms?.join(", ") ?? null,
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
    "signature-capabilities",
    "Signature capability validation",
    contradicted
      ? "FAIL"
      : unknown
        ? "UNKNOWN"
        : "PASS",
    contradicted
      ? "The reported signature contradicts endpoint capabilities."
      : unknown
        ? "Signature capability metadata is incomplete."
        : "Both endpoints report support for the signature.",
    evidence
  );
}

export function assessPQCHandshakeAuthentication(
  scenario: PQCScenario,
  endpoint: AuthenticationEndpoint
): PQCHandshakeAuthenticationResult {

  const authentication = endpoint === "SERVER"
    ? scenario.serverAuthentication
    : scenario.clientAuthentication;

  const signatureScheme = endpoint === "SERVER"
    ? scenario.negotiation.serverSignatureScheme
    : scenario.negotiation.clientSignatureScheme;

  const publicKeyAlgorithm =
    authentication?.certificateChain?.[0]
      ?.publicKeyAlgorithm ?? null;

  const signature = findPQCAlgorithm(
    signatureScheme ?? "",
    "DIGITAL_SIGNATURE"
  );

  const reportedClassification =
    signature?.classification ?? "UNKNOWN";

  const compatibility = assessSignatureCompatibility(
    publicKeyAlgorithm,
    signatureScheme
  );

  const limitations = [
    "Assessment uses simulated metadata only.",
    "No cryptographic verification is performed.",
    "RSA public-key encoding and PSS restrictions are not modeled.",
    "Endpoint capability lists are simplified metadata.",
    "Certificate chain readiness is assessed separately.",
  ];

  const result: PQCHandshakeAuthenticationResult = {
    endpoint,
    publicKeyAlgorithm,
    signatureScheme,
    reportedClassification,
    compatibility,
    readiness: "UNKNOWN",
    findings: [],
    limitations,
  };

  if (endpoint === "CLIENT") {

    const policy =
      scenario.clientAuthenticationPolicy;

    const hasMetadata =
      authentication !== null ||
      signatureScheme !== null;

    if (
      policy === "NOT_REQUESTED" &&
      !hasMetadata
    ) {
      result.readiness = "NOT_APPLICABLE";

      result.findings.push(
        finding(
          endpoint,
          "authentication-policy",
          "Client authentication policy",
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
          "authentication-policy",
          "Client authentication policy",
          "FAIL",
          "Client authentication metadata contradicts the reported policy."
        )
      );

      return result;
    }

    if (
      policy === "REQUIRED" &&
      !hasMetadata
    ) {
      result.findings.push(
        finding(
          endpoint,
          "authentication-policy",
          "Client authentication policy",
          "UNKNOWN",
          "Required client authentication cannot be established from the available metadata."
        )
      );

      return result;
    }

    if (
      policy === "UNKNOWN" ||
      !hasMetadata
    ) {
      result.findings.push(
        finding(
          endpoint,
          "authentication-policy",
          "Client authentication policy",
          "UNKNOWN",
          "Client authentication participation is not established."
        )
      );

      return result;
    }
  }

  const compatibilityStatus =
    compatibility === "MATCHED"
      ? "PASS"
      : compatibility === "MISMATCH"
        ? "FAIL"
        : compatibility === "CONDITIONAL"
          ? "WARNING"
          : "UNKNOWN";

  result.findings = [

    finding(
      endpoint,
      "key-signature-compatibility",
      "Certificate and handshake signature compatibility",
      compatibilityStatus,
      compatibility === "MATCHED"
        ? "The reported public-key and signature parameters match."
        : compatibility === "MISMATCH"
          ? "The reported public-key and signature algorithms are incompatible."
          : compatibility === "CONDITIONAL"
            ? "Algorithm families match, but additional key restrictions require validation."
            : "Compatibility cannot be established."
    ),

    assessHandshakeSignatureBinding(
      scenario,
      endpoint
    ),

    assessSignatureCapabilities(
      scenario,
      endpoint
    ),

    finding(
      endpoint,
      "handshake-completion",
      "Handshake completion",
      scenario.negotiation.handshakeCompleted === true
        ? "PASS"
        : scenario.negotiation.handshakeCompleted === false
          ? "FAIL"
          : "UNKNOWN",
      "Assessment of reported handshake completion."
    ),

  ];

  const validated = result.findings.every(
    item => item.status === "PASS"
  );

  if (validated) {

    if (reportedClassification === "CLASSICAL") {
      result.readiness = "CLASSICAL_ONLY";
    }

    if (reportedClassification === "POST_QUANTUM") {
      result.readiness = "POST_QUANTUM_READY";
    }
  }

  return result;
}

export function assessPQCServerAuthentication(
  scenario: PQCScenario
): PQCHandshakeAuthenticationResult {

  return assessPQCHandshakeAuthentication(
    scenario,
    "SERVER"
  );
}

export function assessPQCClientAuthentication(
  scenario: PQCScenario
): PQCHandshakeAuthenticationResult {

  return assessPQCHandshakeAuthentication(
    scenario,
    "CLIENT"
  );
}
