
export type CertificateSource =
  | "SIMULATED"
  | "OBSERVED";

export type CertificateRole =
  | "LEAF"
  | "INTERMEDIATE"
  | "ROOT";

export type PublicKeyAlgorithm =
  | "RSA"
  | "ECDSA"
  | "ED25519"
  | "ED448"
  | "ML-DSA-44"
  | "ML-DSA-65"
  | "ML-DSA-87"
  | "SLH-DSA"
  | "UNKNOWN";

export type CertificateStatus =
  | "PASS"
  | "WARNING"
  | "FAIL"
  | "UNKNOWN"
  | "NOT_APPLICABLE";

export type CertificateSeverity =
  | "CRITICAL"
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "INFORMATIONAL";

export type CertificateValidityStatus =
  | "VALID"
  | "EXPIRING_SOON"
  | "EXPIRED"
  | "NOT_YET_VALID"
  | "UNKNOWN";

export type CertificateTrustStatus =
  | "VERIFIED"
  | "UNTRUSTED"
  | "ASSUMED"
  | "UNKNOWN";

export type CertificateRevocationStatus =
  | "GOOD"
  | "REVOKED"
  | "UNKNOWN"
  | "NOT_CHECKED";

export type CertificatePQCStatus =
  | "CLASSICAL_ONLY"
  | "POST_QUANTUM"
  | "HYBRID"
  | "UNKNOWN";

export type CertificatePurpose =
  | "SERVER_AUTH"
  | "CLIENT_AUTH";

export type CertificateFindingCategory =
  | "VALIDITY"
  | "IDENTITY"
  | "PUBLIC_KEY"
  | "SIGNATURE"
  | "KEY_USAGE"
  | "EXTENDED_KEY_USAGE"
  | "BASIC_CONSTRAINTS"
  | "CHAIN"
  | "TRUST"
  | "REVOCATION"
  | "PQC";

export interface CertificateIdentity {
  commonName: string | null;
  organization: string | null;
  organizationalUnit: string | null;
  country: string | null;
  distinguishedName: string;
}

export interface CertificatePublicKey {
  algorithm: PublicKeyAlgorithm;
  sizeBits: number | null;
  curve: string | null;
  parameterSet: string | null;
}

export interface CertificateSAN {
  type: "DNS" | "IP" | "URI" | "EMAIL";
  value: string;
}

export interface CertificateValidity {
  notBefore: string;
  notAfter: string;
}

export interface CertificateBasicConstraints {
  isCA: boolean;
  pathLength: number | null;
}

export interface CertificateMetadata {
  id: string;
  role: CertificateRole;
  version: number;

  subject: CertificateIdentity;
  issuer: CertificateIdentity;

  serialNumber: string | null;

  validity: CertificateValidity;

  subjectAlternativeNames: CertificateSAN[];

  publicKey: CertificatePublicKey;

  signatureAlgorithm: string;

  keyUsage: string[] | null;
  extendedKeyUsage: string[] | null;

  basicConstraints:
    CertificateBasicConstraints | null;

  revocationStatus:
    CertificateRevocationStatus;

  selfIssued: boolean | null;
}

export interface CertificateScenario {
  id: string;
  title: string;
  description: string;

  source: CertificateSource;

  purpose: CertificatePurpose;

  expectedHostname: string | null;

  handshakeSignatureScheme: string | null;

  trustStatus: CertificateTrustStatus;

  assessmentTime: string;

  chain: CertificateMetadata[];
}

export interface CertificateReference {
  title: string;
  url: string;
}

export interface CertificateFinding {
  id: string;

  certificateId: string | null;

  category: CertificateFindingCategory;

  title: string;

  status: CertificateStatus;

  severity: CertificateSeverity;

  observedValue: string | null;

  description: string;

  recommendation: string;

  references: CertificateReference[];
}

export interface CertificateValidityResult {
  certificateId: string;

  status: CertificateValidityStatus;

  daysRemaining: number | null;

  notBefore: string;

  notAfter: string;
}

export interface CertificateHostnameResult {
  hostname: string | null;

  status: CertificateStatus;

  matchedSAN: string | null;

  description: string;
}

export interface CertificatePQCResult {
  leafPublicKey: CertificatePQCStatus;

  leafSignature: CertificatePQCStatus;

  chainAuthentication: CertificatePQCStatus;

  handshakeAuthentication: CertificatePQCStatus;

  description: string;

  recommendation: string;
}

export interface CertificateAssessmentSummary {
  totalFindings: number;

  passed: number;

  warnings: number;

  failed: number;

  unknown: number;

  notApplicable: number;

  critical: number;

  high: number;

  medium: number;

  low: number;

  informational: number;
}

export interface CertificateAssessmentResult {
  scenarioId: string;

  source: CertificateSource;

  assessmentTime: string;

  overallStatus: CertificateStatus;

  trustStatus: CertificateTrustStatus;

  hostname: CertificateHostnameResult;

  validity: CertificateValidityResult[];

  pqc: CertificatePQCResult;

  findings: CertificateFinding[];

  summary: CertificateAssessmentSummary;
}
