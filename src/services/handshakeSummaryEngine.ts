
import type {
  Endpoint,
  HandshakeScenario,
} from "../types/handshake";


export interface HandshakeSummary {

  protocol: string;

  cipherSuite: string;

  keyExchangeGroup: string;

  encryption: string;

  hashAlgorithm: string;

  serverAuthentication: string;

  serverSignatureScheme: string;

  clientAuthentication: string;

  clientSignatureScheme: string;

  applicationProtocol: string;

  mutualTLS: boolean;

  helloRetryCount: number;

  estimatedRoundTrips: number;

  totalMessages: number;

  plaintextMessages: number;

  encryptedMessages: number;

}


function getField(
  scenario: HandshakeScenario,
  messageName: string,
  sender: Endpoint,
  fieldName: string
): string | null {

  const message = scenario.messages.find(
    item =>
      item.name === messageName &&
      item.sender === sender
  );

  return message?.fields.find(
    field => field.name === fieldName
  )?.value ?? null;

}


function formatCertificateAlgorithm(
  algorithm: string | null
): string {

  if (!algorithm) {
    return "Unknown";
  }

  const aliases: Record<string, string> = {

    "Elliptic Curve P-256": "ECDSA P-256",

    "Elliptic Curve P-384": "ECDSA P-384",

    "Elliptic Curve P-521": "ECDSA P-521",

  };

  return Object.hasOwn(aliases, algorithm)
    ? aliases[algorithm]
    : algorithm;

}


function getCipherMetadata(
  cipherSuite: string
): {
  encryption: string;
  hashAlgorithm: string;
} {

  let encryption = "Unknown";

  let hashAlgorithm = "Unknown";

  if (cipherSuite.includes("AES_128_GCM")) {

    encryption = "AES-128-GCM";

  } else if (
    cipherSuite.includes("AES_256_GCM")
  ) {

    encryption = "AES-256-GCM";

  } else if (
    cipherSuite.includes("CHACHA20_POLY1305")
  ) {

    encryption = "ChaCha20-Poly1305";

  } else if (
    cipherSuite.includes("AES_128_CBC")
  ) {

    encryption = "AES-128-CBC";

  } else if (
    cipherSuite.includes("AES_256_CBC")
  ) {

    encryption = "AES-256-CBC";

  }


  if (cipherSuite.endsWith("_SHA256")) {

    hashAlgorithm = "SHA-256";

  } else if (
    cipherSuite.endsWith("_SHA384")
  ) {

    hashAlgorithm = "SHA-384";

  } else if (
    cipherSuite.endsWith("_SHA")
  ) {

    hashAlgorithm = "SHA-1";

  }


  return {
    encryption,
    hashAlgorithm,
  };

}


function formatApplicationProtocol(
  protocol: string | null
): string {

  if (protocol === "h2") {
    return "HTTP/2";
  }

  if (protocol === "http/1.1") {
    return "HTTP/1.1";
  }

  return protocol ?? "Unknown";

}


// ==========================================
// Main handshake summary engine
// ==========================================

export function summarizeHandshake(
  scenario: HandshakeScenario
): HandshakeSummary {

  const isTLS13 =
    scenario.version === "TLS 1.3";


  const cipherSuite = getField(
    scenario,
    "ServerHello",
    "SERVER",
    "Selected Cipher Suite"
  ) ?? "Unknown";


  const keyExchangeGroup = getField(
    scenario,
    isTLS13
      ? "ServerHello"
      : "ServerKeyExchange",
    "SERVER",
    "Selected Key Exchange Group"
  ) ?? "Unknown";


  const serverAuthentication =
    formatCertificateAlgorithm(
      getField(
        scenario,
        "Certificate",
        "SERVER",
        "Public Key Algorithm"
      )
    );


  const serverSignatureScheme = getField(
    scenario,
    isTLS13
      ? "CertificateVerify"
      : "ServerKeyExchange",
    "SERVER",
    "Signature Scheme"
  ) ?? "Unknown";


  const mutualTLS = scenario.messages.some(
    message =>
      message.name === "CertificateRequest" &&
      message.sender === "SERVER"
  );


  const clientAuthentication = mutualTLS
    ? formatCertificateAlgorithm(
        getField(
          scenario,
          "Certificate",
          "CLIENT",
          "Public Key Algorithm"
        )
      )
    : "Not requested";


  const clientSignatureScheme = mutualTLS
    ? getField(
        scenario,
        "CertificateVerify",
        "CLIENT",
        "Signature Scheme"
      ) ?? "Unknown"
    : "Not applicable";


  const applicationProtocol =
    formatApplicationProtocol(
      getField(
        scenario,
        isTLS13
          ? "EncryptedExtensions"
          : "ServerHello",
        "SERVER",
        "Selected ALPN"
      )
    );


  const helloRetryCount =
    scenario.messages.filter(
      message =>
        message.name === "HelloRetryRequest" &&
        message.sender === "SERVER"
    ).length;


  const plaintextMessages =
    scenario.messages.filter(
      message =>
        message.protection === "PLAINTEXT"
    ).length;


  const encryptedMessages =
    scenario.messages.filter(
      message =>
        message.protection === "ENCRYPTED"
    ).length;


  const cipherMetadata =
    getCipherMetadata(cipherSuite);


  return {

    protocol: getField(
      scenario,
      "ServerHello",
      "SERVER",
      "Selected Version"
    ) ?? "Unknown",

    cipherSuite,

    keyExchangeGroup,

    encryption: cipherMetadata.encryption,

    hashAlgorithm: cipherMetadata.hashAlgorithm,

    serverAuthentication,

    serverSignatureScheme,

    clientAuthentication,

    clientSignatureScheme,

    applicationProtocol,

    mutualTLS,

    helloRetryCount,

    estimatedRoundTrips:
      isTLS13 ? 1 + helloRetryCount : 2,

    totalMessages: scenario.messages.length,

    plaintextMessages,

    encryptedMessages,

  };

}
