// ==========================================
// TLS Reality Lab
// PQC Intelligence Data Models
// ==========================================

export type PQCSource =
  | "SIMULATED";

export type PQCAlgorithmFamily =
  | "ECDHE"
  | "FFDHE"
  | "RSA"
  | "ECDSA"
  | "EDDSA"
  | "ML_KEM"
  | "ML_DSA"
  | "SLH_DSA"
  | "HYBRID"
  | "UNKNOWN";

export type PQCAlgorithmPurpose =
  | "KEY_ESTABLISHMENT"
  | "DIGITAL_SIGNATURE";

export type PQCClassification =
  | "CLASSICAL"
  | "HYBRID"
  | "POST_QUANTUM"
  | "UNKNOWN";

export type PQCStandardizationStatus =
  | "STANDARDIZED"
  | "DRAFT"
  | "EXPERIMENTAL"
  | "UNKNOWN";

export type PQCReadinessStatus =
  | "CLASSICAL_ONLY"
  | "HYBRID_READY"
  | "POST_QUANTUM_READY"
  | "PARTIALLY_READY"
  | "UNKNOWN";

export type PQCConfidence =
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "UNKNOWN";

export type PQCFindingStatus =
  | "PASS"
  | "WARNING"
  | "FAIL"
  | "UNKNOWN"
  | "NOT_APPLICABLE";

export type PQCSeverity =
  | "CRITICAL"
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "INFO";

export type QuantumExposureStatus =
  | "POTENTIAL_EXPOSURE"
  | "MITIGATED_BY_HYBRID"
  | "MITIGATED_BY_PQC"
  | "UNKNOWN";

export type PQCDeploymentMode =
  | "CLASSICAL"
  | "HYBRID"
  | "POST_QUANTUM"
  | "UNKNOWN";

export type PQCFindingCategory =
  | "PROTOCOL"
  | "KEY_ESTABLISHMENT"
  | "SERVER_AUTHENTICATION"
  | "CLIENT_AUTHENTICATION"
  | "CERTIFICATE_CHAIN"
  | "QUANTUM_EXPOSURE"
  | "COMPATIBILITY"
  | "MIGRATION";

export type PQCMigrationPriority =
  | "IMMEDIATE"
  | "HIGH"
  | "NORMAL"
  | "INFORMATIONAL";

export type PQCMigrationTarget =
  | "CLIENT"
  | "SERVER"
  | "CERTIFICATE_AUTHORITY"
  | "ADC"
  | "BOTH"
  | "ORGANIZATION";

export type PQCClientAuthenticationPolicy =
  | "REQUIRED"
  | "OPTIONAL"
  | "NOT_REQUESTED"
  | "UNKNOWN";


// ==========================================
// Technical References
// ==========================================

export interface PQCReference {

  title: string;

  url: string;

  section?: string;

}


// ==========================================
// Algorithm Registry Metadata
// ==========================================

export interface PQCAlgorithmDefinition {

  id: string;

  name: string;

  aliases: string[];

  family: PQCAlgorithmFamily;

  purpose: PQCAlgorithmPurpose;

  classification: PQCClassification;

  standardizationStatus:
    PQCStandardizationStatus;

  nistSecurityCategory:
    1 | 2 | 3 | 4 | 5 | null;

  components: string[];

  description: string;

  references: PQCReference[];

}


// ==========================================
// TLS Integration Metadata
// ==========================================

export interface PQCTLSBinding {

  id: string;

  algorithmId: string;

  identifier: string;

  identifierType:
    | "SUPPORTED_GROUP"
    | "SIGNATURE_SCHEME";

  codePoint: number | null;

  standardizationStatus:
    PQCStandardizationStatus;

  references: PQCReference[];

}


// ==========================================
// Endpoint Capability Metadata
// ==========================================

export interface PQCEndpointCapabilities {

  supportedProtocols: string[] | null;

  supportedGroups: string[] | null;

  signatureAlgorithms: string[] | null;

  certificateSignatureAlgorithms:
    string[] | null;

}


// ==========================================
// Negotiation Metadata
// ==========================================

export interface PQCNegotiationMetadata {

  protocol: string | null;

  cipherSuite: string | null;

  selectedGroup: string | null;

  serverSignatureScheme: string | null;

  clientSignatureScheme: string | null;

  helloRetryCount: number | null;

  handshakeCompleted: boolean | null;

}


// ==========================================
// Certificate Metadata
// ==========================================

export interface PQCCertificateMetadata {

  publicKeyAlgorithm: string | null;

  signatureAlgorithm: string | null;

  issuerPublicKeyAlgorithm: string | null;

  isTrustAnchor: boolean | null;

}

export interface PQCAuthenticationMetadata {

  certificateChain:
    PQCCertificateMetadata[] | null;

  chainComplete: boolean | null;

  trustValidated: boolean | null;

  identityValidated: boolean | null;

}


// ==========================================
// Simulation Scenario
// ==========================================

export interface PQCScenario {

  id: string;

  title: string;

  description: string;

  source: PQCSource;

  clientCapabilities:
    PQCEndpointCapabilities;

  serverCapabilities:
    PQCEndpointCapabilities;

  negotiation:
    PQCNegotiationMetadata;

  serverAuthentication:
    PQCAuthenticationMetadata;

  clientAuthentication:
    PQCAuthenticationMetadata | null;

  clientAuthenticationPolicy:
    PQCClientAuthenticationPolicy;

}


// ==========================================
// Assessment Evidence
// ==========================================

export interface PQCEvidence {

  id: string;

  source:
    | "CLIENT_CAPABILITIES"
    | "SERVER_CAPABILITIES"
    | "NEGOTIATION_METADATA"
    | "CERTIFICATE_METADATA"
    | "ALGORITHM_REGISTRY"
    | "POLICY_METADATA";

  status:
    | "SUPPORTS"
    | "CONTRADICTS"
    | "INCONCLUSIVE";

  description: string;

  reportedValue: string | null;

}


// ==========================================
// Diagnostic Findings
// ==========================================

export interface PQCFinding {

  id: string;

  title: string;

  category: PQCFindingCategory;

  status: PQCFindingStatus;

  severity: PQCSeverity;

  confidence: PQCConfidence;

  description: string;

  evidence: PQCEvidence[];

  references: PQCReference[];

}


// ==========================================
// Independent Readiness Dimensions
// ==========================================

export interface PQCReadinessDimensions {

  keyEstablishment: PQCReadinessStatus;

  serverHandshakeAuthentication:
    PQCReadinessStatus;

  serverCertificateChain:
    PQCReadinessStatus;

  clientHandshakeAuthentication:
    PQCReadinessStatus | "NOT_APPLICABLE";

  clientCertificateChain:
    PQCReadinessStatus | "NOT_APPLICABLE";

}


// ==========================================
// Quantum Exposure Assessment
// ==========================================

export interface PQCExposureAssessment {

  status: QuantumExposureStatus;

  confidence: PQCConfidence;

  description: string;

  limitations: string[];

  references: PQCReference[];

}


// ==========================================
// Migration Recommendations
// ==========================================

export interface PQCMigrationRecommendation {

  id: string;

  title: string;

  priority: PQCMigrationPriority;

  target: PQCMigrationTarget;

  description: string;

  validationSteps: string[];

  securityConsiderations: string[];

  references: PQCReference[];

}


// ==========================================
// Assessment Summary
// ==========================================

export interface PQCAssessmentSummary {

  totalFindings: number;

  passed: number;

  warnings: number;

  failed: number;

  unknown: number;

  notApplicable: number;

  totalRecommendations: number;

}


// ==========================================
// Consolidated PQC Assessment
// ==========================================

export interface PQCAssessmentResult {

  scenarioId: string;

  source: PQCSource;

  deploymentMode: PQCDeploymentMode;

  overallReadiness: PQCReadinessStatus;

  readiness: PQCReadinessDimensions;

  quantumExposure: PQCExposureAssessment;

  findings: PQCFinding[];

  recommendations:
    PQCMigrationRecommendation[];

  summary: PQCAssessmentSummary;

  limitations: string[];

}
