
export type NegotiationStatus =
  | "MATCHED"
  | "MISMATCH"
  | "UNKNOWN";

export type NegotiationCategory =
  | "PROTOCOL"
  | "CIPHER_SUITE"
  | "KEY_EXCHANGE"
  | "SIGNATURE_SCHEME"
  | "ALPN";

export interface NegotiationParameter {
  id: string;

  category: NegotiationCategory;

  name: string;

  offered: string[];

  selected: string | null;

  notSelected: string[];

  status: NegotiationStatus;

  sourceMessage: string;

  explanation: string;
}

export interface NegotiationResult {
  scenarioId: string;

  source: "SIMULATED";

  parameters: NegotiationParameter[];

  totalParameters: number;

  matchedParameters: number;

  mismatchedParameters: number;

  unknownParameters: number;
}
