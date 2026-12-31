
export type AlgorithmCategory =
  | "PROTOCOL"
  | "CIPHER_SUITE"
  | "KEY_EXCHANGE"
  | "SIGNATURE_SCHEME"
  | "HASH"
  | "SYMMETRIC_ENCRYPTION";

export type SecurityClassification =
  | "MODERN"
  | "ACCEPTABLE"
  | "LEGACY"
  | "DEPRECATED"
  | "INSECURE"
  | "UNKNOWN";

export type QuantumClassification =
  | "CLASSICAL"
  | "HYBRID_PQC"
  | "POST_QUANTUM"
  | "SYMMETRIC"
  | "NOT_APPLICABLE"
  | "UNKNOWN";

export type FindingSeverity =
  | "CRITICAL"
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "INFO";

export type AssessmentStatus =
  | "PASS"
  | "WARNING"
  | "FAIL"
  | "UNKNOWN"
  | "NOT_APPLICABLE";

export type AssessmentSource =
  | "SIMULATED"
  | "OBSERVED";

export type ForwardSecrecyStatus =
  | "SUPPORTED"
  | "NOT_SUPPORTED"
  | "CONDITIONAL"
  | "UNKNOWN"
  | "NOT_APPLICABLE";

export type PQCReadiness =
  | "HYBRID"
  | "POST_QUANTUM"
  | "CLASSICAL_ONLY"
  | "UNKNOWN";

export type HNDLExposure =
  | "POTENTIAL_EXPOSURE"
  | "MITIGATED_BY_HYBRID"
  | "MITIGATED_BY_PQC"
  | "UNKNOWN";


// ==========================================
// Algorithm knowledge base
// ==========================================

export interface TechnicalReference {

  title: string;

  url: string;

}

export interface CryptographicAlgorithm {

  id: string;

  name: string;

  category: AlgorithmCategory;

  classification: SecurityClassification;

  quantumClassification: QuantumClassification;

  description: string;

  recommendation: string;

  references: TechnicalReference[];

  aliases?: string[];

  keySizeBits?: number;

  hashSizeBits?: number;

  classicalSecurityBits?: number;

  forwardSecrecy?: ForwardSecrecyStatus;

  authenticatedEncryption?: boolean;

}


// ==========================================
// Metadata-only assessment input
// ==========================================

export interface SecurityAssessmentInput {

  source: AssessmentSource;

  protocol: string | null;

  cipherSuite: string | null;

  keyExchangeGroup: string | null;

  signatureScheme: string | null;

  alpn: string | null;

}


// ==========================================
// Security findings
// ==========================================

export interface SecurityFinding {

  id: string;

  title: string;

  category: AlgorithmCategory;

  severity: FindingSeverity;

  status: AssessmentStatus;

  observedValue: string | null;

  description: string;

  recommendation: string;

  references: TechnicalReference[];

}


// ==========================================
// PQC readiness
// ==========================================

export interface PQCAssessment {

  keyEstablishment: PQCReadiness;

  authentication: PQCReadiness;

  hndlExposure: HNDLExposure;

  description: string;

  recommendation: string;

}


// ==========================================
// Assessment summary
// ==========================================

export interface SecurityAssessmentSummary {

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


// ==========================================
// Complete assessment result
// ==========================================

export interface SecurityAssessmentResult {

  source: AssessmentSource;

  input: SecurityAssessmentInput;

  findings: SecurityFinding[];

  summary: SecurityAssessmentSummary;

  pqc: PQCAssessment;

  forwardSecrecy: ForwardSecrecyStatus;

  overallStatus: AssessmentStatus;

}
