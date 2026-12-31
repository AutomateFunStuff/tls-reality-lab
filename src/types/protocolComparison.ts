import type {
  HandshakeSummary,
} from "../services/handshakeSummaryEngine";

import type {
  TLSVersion,
} from "./handshake";


export type ComparisonStatus =
  | "SAME"
  | "DIFFERENT"
  | "UNKNOWN";


export type ComparisonCategory =
  | "PROTOCOL"
  | "CRYPTOGRAPHY"
  | "AUTHENTICATION"
  | "PERFORMANCE"
  | "VISIBILITY";


export type CertificateVisibility =
  | "PLAINTEXT"
  | "ENCRYPTED"
  | "NOT_REQUESTED"
  | "UNKNOWN";


export interface ComparisonScenario {

  id: string;

  title: string;

  version: TLSVersion;

  source: "SIMULATED";

  summary: HandshakeSummary;

  serverCertificateVisibility:
    CertificateVisibility;

  clientCertificateVisibility:
    CertificateVisibility;

  plaintextPercentage: number;

  encryptedPercentage: number;

}


export interface ComparisonParameter {

  id: string;

  category: ComparisonCategory;

  label: string;

  leftValue: string;

  rightValue: string;

  status: ComparisonStatus;

  explanation: string;

}


export interface ComparisonStatistics {

  totalParameters: number;

  sameParameters: number;

  differentParameters: number;

  unknownParameters: number;

}


export interface ComparisonPerformance {

  networkRTTMs: number;

  leftEstimatedLatencyMs: number;

  rightEstimatedLatencyMs: number;

  latencyDifferenceMs: number;

  roundTripDifference: number;

  messageCountDifference: number;

  encryptedPercentagePointDifference: number;

}


export interface ProtocolComparisonResult {

  source: "SIMULATED";

  left: ComparisonScenario;

  right: ComparisonScenario;

  parameters: ComparisonParameter[];

  statistics: ComparisonStatistics;

  performance: ComparisonPerformance;

}
