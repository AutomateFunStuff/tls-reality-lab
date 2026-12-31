import type {
  Endpoint,
  HandshakeScenario,
} from "../types/handshake";

import type {
  AssessmentStatus,
  SecurityFinding,
} from "../types/securityAssessment";

import {
  references,
} from "../data/cryptographicAlgorithms";

import {
  analyzeNegotiation,
} from "./negotiationEngine";


export type AuthenticationKeyFamily =
  | "RSA"
  | "ECDSA"
  | "ED25519"
  | "ED448"
  | "UNKNOWN";


export function classifyCertificateKey(
  value: string | null
): AuthenticationKeyFamily {

  const normalized =
    value?.trim().toLowerCase() ?? "";

  if (/^rsa(?:\s+\d+)?$/.test(normalized)) {
    return "RSA";
  }

  if (
    /^(ecdsa|elliptic curve)(?:\s|$)/
      .test(normalized)
  ) {
    return "ECDSA";
  }

  if (normalized === "ed25519") {
    return "ED25519";
  }

  if (normalized === "ed448") {
    return "ED448";
  }

  return "UNKNOWN";

}


export function classifySignatureScheme(
  value: string | null
): AuthenticationKeyFamily {

  const normalized =
    value?.trim().toLowerCase() ?? "";

  if (
    /^rsa_(pss_rsae|pss_pss|pkcs1)_sha(1|256|384|512)$/
      .test(normalized)
  ) {
    return "RSA";
  }

  if (
    /^ecdsa_(secp256r1_sha256|secp384r1_sha384|secp521r1_sha512|sha1)$/
      .test(normalized)
  ) {
    return "ECDSA";
  }

  if (normalized === "ed25519") {
    return "ED25519";
  }

  if (normalized === "ed448") {
    return "ED448";
  }

  return "UNKNOWN";

}


export function assessAuthenticationCompatibility(
  scenario: HandshakeScenario,
  endpoint: Endpoint
): SecurityFinding {

  const isServer = endpoint === "SERVER";

  const role = isServer ? "Server" : "Client";

  const certificate = scenario.messages.find(
    message =>
      message.name === "Certificate" &&
      message.sender === endpoint
  );

  const publicKey = certificate?.fields.find(
    field => field.name === "Public Key Algorithm"
  )?.value ?? null;

  const negotiation = analyzeNegotiation(scenario);

  const signature = negotiation.parameters.find(
    parameter =>
      parameter.id === (
        isServer
          ? "signature-scheme"
          : "client-signature-scheme"
      )
  )?.selected ?? null;

  const keyFamily =
    classifyCertificateKey(publicKey);

  const signatureFamily =
    classifySignatureScheme(signature);

  const normalizedSignature =
    signature?.trim().toLowerCase() ?? "";

  let status: AssessmentStatus = "UNKNOWN";

  let description =
    "Available metadata is insufficient to establish authentication compatibility.";

  if (
    scenario.version === "TLS 1.3" &&
    normalizedSignature.startsWith("rsa_pkcs1_")
  ) {

    status = "FAIL";

    description =
      "RSA PKCS#1 v1.5 is not permitted for TLS 1.3 CertificateVerify signatures.";

  } else if (
    keyFamily !== "UNKNOWN" &&
    signatureFamily !== "UNKNOWN"
  ) {

    if (keyFamily !== signatureFamily) {

      status = "FAIL";

      description =
        "The certificate key family is incompatible with the reported handshake signature family.";

    } else if (
      keyFamily === "ECDSA" &&
      scenario.version === "TLS 1.3"
    ) {

      const curve = publicKey?.match(
        /\b(P-256|P-384|P-521)\b/i
      )?.[1].toUpperCase();

      const expectedSchemes: Record<string, string> = {
        "P-256": "ecdsa_secp256r1_sha256",
        "P-384": "ecdsa_secp384r1_sha384",
        "P-521": "ecdsa_secp521r1_sha512",
      };

      if (curve) {

        status =
          expectedSchemes[curve] === normalizedSignature
            ? "PASS"
            : "FAIL";

        description =
          status === "PASS"
            ? "The reported ECDSA certificate curve matches the TLS 1.3 signature scheme."
            : "The reported ECDSA certificate curve does not match the TLS 1.3 signature scheme.";

      }

    } else if (
      keyFamily === "RSA" &&
      normalizedSignature.startsWith("rsa_pss_")
    ) {

      status = "UNKNOWN";

      description =
        "RSA key family matches, but public key encoding and RSA-PSS restrictions require additional metadata.";

    } else {

      status = "PASS";

      description =
        "The reported certificate and handshake signature key families are compatible.";

    }

  }

  return {

    id: `${endpoint.toLowerCase()}-authentication-compatibility`,

    title: `${role} Authentication Compatibility`,

    category: "SIGNATURE_SCHEME",

    severity: status === "FAIL" ? "HIGH" : "INFO",

    status,

    observedValue: publicKey && signature
      ? `${publicKey} / ${signature}`
      : null,

    description,

    recommendation:
      status === "PASS"
        ? "Retain compatible authentication algorithms and independently validate certificate trust."
        : "Verify certificate public key metadata and protocol-specific signature requirements.",

    references: [
      scenario.version === "TLS 1.3"
        ? references.tls13
        : references.tls12,
    ],

  };

}


export function assessAuthenticationContext(
  scenario: HandshakeScenario
): SecurityFinding[] {

  const findings = [
    assessAuthenticationCompatibility(
      scenario,
      "SERVER"
    ),
  ];

  const clientRequested = scenario.messages.some(
    message =>
      message.name === "CertificateRequest" &&
      message.sender === "SERVER"
  );

  if (clientRequested) {

    findings.push(
      assessAuthenticationCompatibility(
        scenario,
        "CLIENT"
      )
    );

  }

  return findings;

}
