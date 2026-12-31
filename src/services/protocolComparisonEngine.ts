import type {
  Endpoint,
  HandshakeScenario,
} from "../types/handshake";

import type {
  CertificateVisibility,
  ComparisonCategory,
  ComparisonParameter,
  ComparisonScenario,
  ComparisonStatus,
  ComparisonStatistics,
  ProtocolComparisonResult,
} from "../types/protocolComparison";

import {
  summarizeHandshake,
} from "./handshakeSummaryEngine";


// ==========================================
// Configuration
// ==========================================

export const DEFAULT_NETWORK_RTT_MS = 50;


// ==========================================
// Certificate Visibility
// ==========================================

export function getCertificateVisibility(
  scenario: HandshakeScenario,
  sender: Endpoint
): CertificateVisibility {

  const certificate = scenario.messages.find(
    message =>
      message.name === "Certificate" &&
      message.sender === sender
  );

  if (certificate) {

    return certificate.protection;

  }

  if (sender === "CLIENT") {

    const certificateRequested =
      scenario.messages.some(
        message =>
          message.name === "CertificateRequest" &&
          message.sender === "SERVER"
      );

    if (!certificateRequested) {

      return "NOT_REQUESTED";

    }

  }

  return "UNKNOWN";

}


// ==========================================
// Percentage Calculation
// ==========================================

export function calculatePercentage(
  count: number,
  total: number
): number {

  if (
    !Number.isFinite(count) ||
    !Number.isFinite(total) ||
    count < 0 ||
    total <= 0 ||
    count > total
  ) {

    return 0;

  }

  return Math.round(
    count / total * 10000
  ) / 100;

}


// ==========================================
// Scenario Metadata
// ==========================================

export function createComparisonScenario(
  scenario: HandshakeScenario
): ComparisonScenario {

  const summary = summarizeHandshake(scenario);

  return {

    id: scenario.id,

    title: scenario.title,

    version: scenario.version,

    source: scenario.source,

    summary,

    serverCertificateVisibility:
      getCertificateVisibility(
        scenario,
        "SERVER"
      ),

    clientCertificateVisibility:
      getCertificateVisibility(
        scenario,
        "CLIENT"
      ),

    plaintextPercentage:
      calculatePercentage(
        summary.plaintextMessages,
        summary.totalMessages
      ),

    encryptedPercentage:
      calculatePercentage(
        summary.encryptedMessages,
        summary.totalMessages
      ),

  };

}


// ==========================================
// Comparison Status
// ==========================================

export function determineComparisonStatus(
  leftValue: string,
  rightValue: string
): ComparisonStatus {

  const left = leftValue.trim();

  const right = rightValue.trim();

  if (
    !left ||
    !right ||
    left.toLowerCase() === "unknown" ||
    right.toLowerCase() === "unknown"
  ) {

    return "UNKNOWN";

  }

  return left === right
    ? "SAME"
    : "DIFFERENT";

}


// ==========================================
// Comparison Parameter
// ==========================================

export function createComparisonParameter(
  id: string,
  category: ComparisonCategory,
  label: string,
  leftValue: string,
  rightValue: string,
  explanation: string
): ComparisonParameter {

  return {

    id,

    category,

    label,

    leftValue,

    rightValue,

    status: determineComparisonStatus(
      leftValue,
      rightValue
    ),

    explanation,

  };

}


// ==========================================
// Comparison Statistics
// ==========================================

export function summarizeComparison(
  parameters: ComparisonParameter[]
): ComparisonStatistics {

  return {

    totalParameters: parameters.length,

    sameParameters:
      parameters.filter(
        item => item.status === "SAME"
      ).length,

    differentParameters:
      parameters.filter(
        item => item.status === "DIFFERENT"
      ).length,

    unknownParameters:
      parameters.filter(
        item => item.status === "UNKNOWN"
      ).length,

  };

}


// ==========================================
// Main Protocol Comparison Engine
// ==========================================

export function compareHandshakes(
  leftScenario: HandshakeScenario,
  rightScenario: HandshakeScenario,
  networkRTTMs = DEFAULT_NETWORK_RTT_MS
): ProtocolComparisonResult {

  if (
    !Number.isFinite(networkRTTMs) ||
    networkRTTMs < 0
  ) {

    throw new RangeError(
      "Network RTT must be a finite non-negative number."
    );

  }


  const left =
    createComparisonScenario(leftScenario);

  const right =
    createComparisonScenario(rightScenario);


  const a = left.summary;

  const b = right.summary;


  const parameters: ComparisonParameter[] = [

    createComparisonParameter(
      "protocol",
      "PROTOCOL",
      "TLS Protocol",
      a.protocol,
      b.protocol,
      "The negotiated TLS protocol version."
    ),

    createComparisonParameter(
      "cipher-suite",
      "CRYPTOGRAPHY",
      "Cipher Suite",
      a.cipherSuite,
      b.cipherSuite,
      "The cipher suite selected by the server."
    ),

    createComparisonParameter(
      "key-exchange",
      "CRYPTOGRAPHY",
      "Key Exchange Group",
      a.keyExchangeGroup,
      b.keyExchangeGroup,
      "The selected key exchange group."
    ),

    createComparisonParameter(
      "encryption",
      "CRYPTOGRAPHY",
      "Encryption Algorithm",
      a.encryption,
      b.encryption,
      "The symmetric encryption algorithm identified from the cipher suite."
    ),

    createComparisonParameter(
      "cipher-hash",
      "CRYPTOGRAPHY",
      "Cipher Suite Hash",
      a.hashAlgorithm,
      b.hashAlgorithm,
      "The hash identified from the cipher suite name. Its role depends on the protocol and cipher suite."
    ),

    createComparisonParameter(
      "server-certificate",
      "AUTHENTICATION",
      "Server Certificate Public Key",
      a.serverAuthentication,
      b.serverAuthentication,
      "The public key algorithm of the server certificate."
    ),

    createComparisonParameter(
      "server-signature",
      "AUTHENTICATION",
      "Server Authentication Signature",
      a.serverSignatureScheme,
      b.serverSignatureScheme,
      "The server handshake authentication signature scheme."
    ),

    createComparisonParameter(
      "client-certificate",
      "AUTHENTICATION",
      "Client Certificate Public Key",
      a.clientAuthentication,
      b.clientAuthentication,
      "The public key algorithm of the client certificate, when requested."
    ),

    createComparisonParameter(
      "client-signature",
      "AUTHENTICATION",
      "Client Authentication Signature",
      a.clientSignatureScheme,
      b.clientSignatureScheme,
      "The client handshake authentication signature scheme."
    ),

    createComparisonParameter(
      "client-auth-requested",
      "AUTHENTICATION",
      "Client Certificate Requested",
      a.mutualTLS ? "Yes" : "No",
      b.mutualTLS ? "Yes" : "No",
      "Indicates whether the server sent CertificateRequest. This alone does not prove successful client authentication."
    ),

    createComparisonParameter(
      "alpn",
      "PROTOCOL",
      "Application Protocol",
      a.applicationProtocol,
      b.applicationProtocol,
      "The application protocol selected through ALPN."
    ),

    createComparisonParameter(
      "server-certificate-visibility",
      "VISIBILITY",
      "Server Certificate Visibility",
      left.serverCertificateVisibility,
      right.serverCertificateVisibility,
      "Whether the simulated server certificate message is plaintext or encrypted."
    ),

    createComparisonParameter(
      "client-certificate-visibility",
      "VISIBILITY",
      "Client Certificate Visibility",
      left.clientCertificateVisibility,
      right.clientCertificateVisibility,
      "Whether the simulated client certificate message is plaintext, encrypted, or not requested."
    ),

    createComparisonParameter(
      "round-trips",
      "PERFORMANCE",
      "Estimated Handshake RTT",
      `${a.estimatedRoundTrips} RTT`,
      `${b.estimatedRoundTrips} RTT`,
      "Estimated round trips for the simulated full handshake, excluding TCP establishment."
    ),

    createComparisonParameter(
      "retry-count",
      "PERFORMANCE",
      "HelloRetryRequest Count",
      String(a.helloRetryCount),
      String(b.helloRetryCount),
      "The number of simulated HelloRetryRequest messages."
    ),

    createComparisonParameter(
      "total-messages",
      "VISIBILITY",
      "Total Protocol Messages",
      String(a.totalMessages),
      String(b.totalMessages),
      "Number of simulated protocol messages, including ChangeCipherSpec where applicable."
    ),

    createComparisonParameter(
      "plaintext-messages",
      "VISIBILITY",
      "Plaintext Messages",
      String(a.plaintextMessages),
      String(b.plaintextMessages),
      "Number of simulated plaintext protocol messages."
    ),

    createComparisonParameter(
      "encrypted-messages",
      "VISIBILITY",
      "Encrypted Messages",
      String(a.encryptedMessages),
      String(b.encryptedMessages),
      "Number of simulated encrypted protocol messages."
    ),

    createComparisonParameter(
      "encrypted-percentage",
      "VISIBILITY",
      "Encrypted Message Percentage",
      a.totalMessages > 0
        ? `${left.encryptedPercentage}%`
        : "Unknown",
      b.totalMessages > 0
        ? `${right.encryptedPercentage}%`
        : "Unknown",
      "Percentage of protocol messages marked encrypted, not percentage of encrypted bytes."
    ),

  ];


  const leftEstimatedLatencyMs =
    a.estimatedRoundTrips * networkRTTMs;

  const rightEstimatedLatencyMs =
    b.estimatedRoundTrips * networkRTTMs;


  return {

    source: "SIMULATED",

    left,

    right,

    parameters,

    statistics:
      summarizeComparison(parameters),

    performance: {

      networkRTTMs,

      leftEstimatedLatencyMs,

      rightEstimatedLatencyMs,

      latencyDifferenceMs:
        rightEstimatedLatencyMs -
        leftEstimatedLatencyMs,

      roundTripDifference:
        b.estimatedRoundTrips -
        a.estimatedRoundTrips,

      messageCountDifference:
        b.totalMessages -
        a.totalMessages,

      encryptedPercentagePointDifference:
        Math.round(
          (
            right.encryptedPercentage -
            left.encryptedPercentage
          ) * 100
        ) / 100,

    },

  };

}
