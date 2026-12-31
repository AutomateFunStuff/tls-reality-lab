import type {
  Endpoint,
  TLSVersion,
  HandshakeMessage,
} from "./handshake";


// ==========================================
// 1. Failure Categories
// ==========================================

export type FailureCategory =
  | "PROTOCOL"
  | "CIPHER_SUITE"
  | "KEY_EXCHANGE"
  | "SIGNATURE_ALGORITHM"
  | "CERTIFICATE"
  | "CLIENT_AUTHENTICATION"
  | "APPLICATION_PROTOCOL"
  | "HANDSHAKE_SEQUENCE"
  | "UNKNOWN";


// ==========================================
// 2. Handshake Failure Stages
// ==========================================

export type FailureStage =
  | "CLIENT_HELLO"
  | "SERVER_HELLO"
  | "HELLO_RETRY_REQUEST"
  | "KEY_ESTABLISHMENT"
  | "SERVER_AUTHENTICATION"
  | "CLIENT_AUTHENTICATION"
  | "APPLICATION_PROTOCOL_NEGOTIATION"
  | "HANDSHAKE_VERIFICATION"
  | "UNKNOWN";


// ==========================================
// 3. Assessment Classification
// ==========================================

export type FailureSeverity =
  | "CRITICAL"
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "INFO";

export type DiagnosticConfidence =
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "UNKNOWN";

export type RootCauseStatus =
  | "SUPPORTED_BY_METADATA"
  | "POSSIBLE"
  | "INSUFFICIENT_EVIDENCE"
  | "CONTRADICTED";

export type FailureSource = "SIMULATED";


// ==========================================
// 4. TLS Alert Metadata
// ==========================================

export type AlertVisibility =
  | "PLAINTEXT"
  | "ENCRYPTED"
  | "UNKNOWN";

export type AlertLevel =
  | "WARNING"
  | "FATAL"
  | "UNKNOWN";

export interface TLSAlertMetadata {

  description: string;

  code: number | null;

  level: AlertLevel;

  sender: Endpoint | null;

  receiver: Endpoint | null;

  visibility: AlertVisibility;

}


// ==========================================
// 5. Technical References
// ==========================================

export interface FailureReference {

  title: string;

  url: string;

  section?: string;

}


// ==========================================
// 6. TLS Alert Knowledge Base
// ==========================================

export interface TLSAlertDefinition {

  code: number;

  name: string;

  description: string;

  applicableVersions: TLSVersion[];

  possibleCategories: FailureCategory[];

  possibleStages: FailureStage[];

  diagnosticLimitations: string;

  references: FailureReference[];

}


// ==========================================
// 7. Capability Metadata
// ==========================================

export interface EndpointTLSCapabilities {

  supportedVersions: TLSVersion[] | null;

  cipherSuites: string[] | null;

  supportedGroups: string[] | null;

  signatureAlgorithms: string[] | null;

  applicationProtocols: string[] | null;

}


// ==========================================
// 8. Certificate Failure Metadata
// ==========================================

export type CertificatePresence =
  | "PRESENT"
  | "ABSENT"
  | "UNKNOWN";

export type CertificateValidity =
  | "VALID"
  | "EXPIRED"
  | "NOT_YET_VALID"
  | "UNKNOWN";

export type CertificateTrust =
  | "TRUSTED"
  | "UNTRUSTED"
  | "UNKNOWN";

export type CertificateIdentity =
  | "MATCHED"
  | "MISMATCH"
  | "UNKNOWN"
  | "NOT_APPLICABLE";

export interface CertificateFailureMetadata {

  presence: CertificatePresence;

  validity: CertificateValidity;

  trust: CertificateTrust;

  identity: CertificateIdentity;

  publicKeyAlgorithm: string | null;

}


// ==========================================
// 9. Reported Negotiation Metadata
// ==========================================

export interface FailureNegotiationMetadata {

  selectedVersion: TLSVersion | null;

  selectedCipherSuite: string | null;

  selectedGroup: string | null;

  serverSignatureScheme: string | null;

  clientSignatureScheme: string | null;

  selectedApplicationProtocol: string | null;

  clientKeyShareGroups: string[] | null;

  serverKeyShareGroup: string | null;

  helloRetryCount: number | null;

}


// ==========================================
// 10. Client Authentication Policy
// ==========================================

export type ClientAuthenticationPolicy =
  | "REQUIRED"
  | "OPTIONAL"
  | "NOT_REQUESTED"
  | "UNKNOWN";


// ==========================================
// 11. Failure Scenario
// ==========================================

export interface FailureScenario {

  id: string;

  title: string;

  description: string;

  source: FailureSource;

  attemptedVersion: TLSVersion | null;

  clientCapabilities: EndpointTLSCapabilities;

  serverCapabilities: EndpointTLSCapabilities;

  negotiation: FailureNegotiationMetadata;

  serverCertificate: CertificateFailureMetadata;

  clientCertificate: CertificateFailureMetadata;

  clientAuthenticationPolicy:
    ClientAuthenticationPolicy;

  messages: HandshakeMessage[];

  alert: TLSAlertMetadata | null;

  reportedFailureStage: FailureStage;

}


// ==========================================
// 12. Diagnostic Evidence
// ==========================================

export type EvidenceSource =
  | "TLS_ALERT"
  | "CLIENT_CAPABILITIES"
  | "SERVER_CAPABILITIES"
  | "NEGOTIATION_METADATA"
  | "CERTIFICATE_METADATA"
  | "AUTHENTICATION_POLICY"
  | "HANDSHAKE_SEQUENCE";

export type EvidenceStatus =
  | "SUPPORTS"
  | "CONTRADICTS"
  | "INCONCLUSIVE";

export interface DiagnosticEvidence {

  id: string;

  source: EvidenceSource;

  status: EvidenceStatus;

  description: string;

  expectedValue: string | null;

  reportedValue: string | null;

}


// ==========================================
// 13. Root Cause Intelligence
// ==========================================

export interface FailureRootCause {

  id: string;

  title: string;

  category: FailureCategory;

  stage: FailureStage;

  severity: FailureSeverity;

  confidence: DiagnosticConfidence;

  status: RootCauseStatus;

  description: string;

  evidence: DiagnosticEvidence[];

  references: FailureReference[];

}


// ==========================================
// 14. Remediation Intelligence
// ==========================================

export type RemediationPriority =
  | "IMMEDIATE"
  | "HIGH"
  | "NORMAL"
  | "INFORMATIONAL";

export type RemediationTarget =
  | "CLIENT"
  | "SERVER"
  | "BOTH"
  | "CERTIFICATE_AUTHORITY"
  | "ADC"
  | "UNKNOWN";

export interface FailureRemediation {

  id: string;

  rootCauseId: string;

  title: string;

  priority: RemediationPriority;

  target: RemediationTarget;

  description: string;

  validationSteps: string[];

  securityConsiderations: string[];

  references: FailureReference[];

}


// ==========================================
// 15. Assessment Summary
// ==========================================

export interface FailureAssessmentSummary {

  totalRootCauses: number;

  supportedRootCauses: number;

  possibleRootCauses: number;

  insufficientEvidence: number;

  contradictedRootCauses: number;

  totalRemediations: number;

}


// ==========================================
// 16. Consolidated Failure Assessment
// ==========================================

export type FailureAssessmentStatus =
  | "ROOT_CAUSE_IDENTIFIED"
  | "POSSIBLE_ROOT_CAUSE"
  | "INSUFFICIENT_EVIDENCE";

export interface FailureAssessmentResult {

  scenarioId: string;

  source: FailureSource;

  status: FailureAssessmentStatus;

  alert: TLSAlertMetadata | null;

  failureStage: FailureStage;

  reportingEndpoint: Endpoint | null;

  primaryRootCauseId: string | null;

  rootCauses: FailureRootCause[];

  remediations: FailureRemediation[];

  summary: FailureAssessmentSummary;

  limitations: string[];

}
