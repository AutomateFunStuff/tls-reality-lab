
export type TLSVersion = "TLS 1.2" | "TLS 1.3";

export type Endpoint = "CLIENT" | "SERVER";

export type Protection = "PLAINTEXT" | "ENCRYPTED";

export interface CryptoField {
  name: string;
  value: string;
  explanation: string;
}

export interface HandshakeMessage {
  id: number;
  name: string;
  sender: Endpoint;
  receiver: Endpoint;
  protection: Protection;
  summary: string;
  explanation: string;
  fields: CryptoField[];
  rfcReference: string;
}

export interface HandshakeScenario {
  id: string;
  title: string;
  version: TLSVersion;
  description: string;
  source: "SIMULATED";
  messages: HandshakeMessage[];
}
