import type {
  TLSAlertDefinition,
} from "../types/failureIntelligence";

import type {
  TLSVersion,
} from "../types/handshake";


// ==========================================
// 1. Technical References
// ==========================================

const references = {

  tls12: {
    title: "RFC 5246 - TLS 1.2 Alert Protocol",
    url: "https://www.rfc-editor.org/rfc/rfc5246#section-7.2",
    section: "7.2",
  },

  tls13: {
    title: "RFC 8446 - TLS 1.3 Alert Protocol",
    url: "https://www.rfc-editor.org/rfc/rfc8446#section-6",
    section: "6",
  },

  alpn: {
    title: "RFC 7301 - ALPN",
    url: "https://www.rfc-editor.org/rfc/rfc7301#section-3.2",
    section: "3.2",
  },

  sni: {
    title: "RFC 6066 - Server Name Indication",
    url: "https://www.rfc-editor.org/rfc/rfc6066#section-3",
    section: "3",
  },

  fallback: {
    title: "RFC 7507 - TLS Fallback SCSV",
    url: "https://www.rfc-editor.org/rfc/rfc7507",
  },

  registry: {
    title: "IANA TLS Alert Registry",
    url: "https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-6",
  },

};

const bothVersions: TLSVersion[] = [
  "TLS 1.2",
  "TLS 1.3",
];


// ==========================================
// 2. TLS Alert Definitions
// ==========================================

const definitions: TLSAlertDefinition[] = [

  {
    code: 0,
    name: "close_notify",
    description:
      "The sender indicates that it will send no more TLS messages on this connection.",
    applicableVersions: bothVersions,
    possibleCategories: [],
    possibleStages: [],
    diagnosticLimitations:
      "Orderly TLS closure is not inherently a handshake failure.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 10,
    name: "unexpected_message",
    description:
      "A TLS message was received that was inappropriate for the current protocol state.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "HANDSHAKE_SEQUENCE",
    ],
    possibleStages: [
      "UNKNOWN",
    ],
    diagnosticLimitations:
      "The alert alone does not identify the unexpected message or exact protocol state.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 20,
    name: "bad_record_mac",
    description:
      "The endpoint could not successfully authenticate or process a protected TLS record.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "UNKNOWN",
    ],
    possibleStages: [
      "UNKNOWN",
    ],
    diagnosticLimitations:
      "The alert does not independently establish corruption, implementation defects or the exact underlying cause.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 22,
    name: "record_overflow",
    description:
      "A TLS record exceeded the permitted record size.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "PROTOCOL",
    ],
    possibleStages: [
      "UNKNOWN",
    ],
    diagnosticLimitations:
      "Record size and protocol context are needed to identify the underlying violation.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 40,
    name: "handshake_failure",
    description:
      "The sender was unable to negotiate an acceptable set of security parameters.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "PROTOCOL",
      "CIPHER_SUITE",
      "KEY_EXCHANGE",
      "SIGNATURE_ALGORITHM",
      "CLIENT_AUTHENTICATION",
    ],
    possibleStages: [
      "CLIENT_HELLO",
      "SERVER_HELLO",
      "KEY_ESTABLISHMENT",
      "SERVER_AUTHENTICATION",
      "CLIENT_AUTHENTICATION",
    ],
    diagnosticLimitations:
      "This is a generic alert. Additional capability, policy and handshake metadata are required.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 42,
    name: "bad_certificate",
    description:
      "A certificate was unacceptable, such as because of corruption or invalid certificate signatures.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "CERTIFICATE",
      "CLIENT_AUTHENTICATION",
    ],
    possibleStages: [
      "SERVER_AUTHENTICATION",
      "CLIENT_AUTHENTICATION",
    ],
    diagnosticLimitations:
      "The exact certificate validation error must be obtained from the validating endpoint.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 43,
    name: "unsupported_certificate",
    description:
      "The received certificate is of an unsupported type.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "CERTIFICATE",
      "SIGNATURE_ALGORITHM",
    ],
    possibleStages: [
      "SERVER_AUTHENTICATION",
      "CLIENT_AUTHENTICATION",
    ],
    diagnosticLimitations:
      "Certificate type, algorithm and endpoint policy metadata are needed.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 44,
    name: "certificate_revoked",
    description:
      "A certificate was reported as revoked by its issuer.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "CERTIFICATE",
    ],
    possibleStages: [
      "SERVER_AUTHENTICATION",
      "CLIENT_AUTHENTICATION",
    ],
    diagnosticLimitations:
      "The reported alert does not independently verify current revocation status.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 45,
    name: "certificate_expired",
    description:
      "A certificate has expired or is otherwise outside its validity period.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "CERTIFICATE",
    ],
    possibleStages: [
      "SERVER_AUTHENTICATION",
      "CLIENT_AUTHENTICATION",
    ],
    diagnosticLimitations:
      "Certificate validity dates and the validating endpoint's clock are needed.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 46,
    name: "certificate_unknown",
    description:
      "An unspecified certificate processing problem made the certificate unacceptable.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "CERTIFICATE",
    ],
    possibleStages: [
      "SERVER_AUTHENTICATION",
      "CLIENT_AUTHENTICATION",
    ],
    diagnosticLimitations:
      "The alert does not uniquely identify trust, identity, validity or policy failures.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 47,
    name: "illegal_parameter",
    description:
      "A handshake field was invalid or inconsistent with other protocol parameters.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "PROTOCOL",
      "KEY_EXCHANGE",
      "HANDSHAKE_SEQUENCE",
    ],
    possibleStages: [
      "CLIENT_HELLO",
      "SERVER_HELLO",
      "HELLO_RETRY_REQUEST",
      "KEY_ESTABLISHMENT",
      "UNKNOWN",
    ],
    diagnosticLimitations:
      "The invalid parameter must be identified using additional handshake metadata.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 48,
    name: "unknown_ca",
    description:
      "The received certificate chain could not be accepted because an appropriate trusted CA could not be located or matched.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "CERTIFICATE",
      "CLIENT_AUTHENTICATION",
    ],
    possibleStages: [
      "SERVER_AUTHENTICATION",
      "CLIENT_AUTHENTICATION",
    ],
    diagnosticLimitations:
      "The certificate chain and validating endpoint's trust configuration must be examined.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 49,
    name: "access_denied",
    description:
      "Access was denied following application of an authorization or access control policy.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "CLIENT_AUTHENTICATION",
      "UNKNOWN",
    ],
    possibleStages: [
      "CLIENT_AUTHENTICATION",
      "UNKNOWN",
    ],
    diagnosticLimitations:
      "Authentication and authorization are separate. The exact access policy must be examined.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 50,
    name: "decode_error",
    description:
      "A TLS message could not be decoded because its encoding or length was invalid.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "PROTOCOL",
      "HANDSHAKE_SEQUENCE",
    ],
    possibleStages: [
      "UNKNOWN",
    ],
    diagnosticLimitations:
      "The affected message and encoding violation cannot be determined from the alert alone.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 51,
    name: "decrypt_error",
    description:
      "A handshake cryptographic verification operation failed.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "SIGNATURE_ALGORITHM",
      "HANDSHAKE_SEQUENCE",
    ],
    possibleStages: [
      "SERVER_AUTHENTICATION",
      "CLIENT_AUTHENTICATION",
      "HANDSHAKE_VERIFICATION",
    ],
    diagnosticLimitations:
      "The alert alone does not establish which verification operation failed.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 70,
    name: "protocol_version",
    description:
      "The attempted TLS protocol version is recognized but not supported.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "PROTOCOL",
    ],
    possibleStages: [
      "CLIENT_HELLO",
      "SERVER_HELLO",
    ],
    diagnosticLimitations:
      "Both endpoint version policies are needed to establish the exact incompatibility.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 71,
    name: "insufficient_security",
    description:
      "The available security parameters do not satisfy the endpoint's security requirements.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "CIPHER_SUITE",
      "KEY_EXCHANGE",
      "SIGNATURE_ALGORITHM",
    ],
    possibleStages: [
      "CLIENT_HELLO",
      "SERVER_HELLO",
      "KEY_ESTABLISHMENT",
    ],
    diagnosticLimitations:
      "The endpoint's effective security policy must be examined.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 80,
    name: "internal_error",
    description:
      "An internal endpoint error prevented continuation of the TLS connection.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "UNKNOWN",
    ],
    possibleStages: [
      "UNKNOWN",
    ],
    diagnosticLimitations:
      "Endpoint diagnostics are required. The alert does not establish peer misconfiguration.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 86,
    name: "inappropriate_fallback",
    description:
      "An inappropriate protocol fallback attempt was detected.",
    applicableVersions: [
      "TLS 1.2",
    ],
    possibleCategories: [
      "PROTOCOL",
    ],
    possibleStages: [
      "CLIENT_HELLO",
    ],
    diagnosticLimitations:
      "The offered version, fallback signaling and server version capabilities must be examined.",
    references: [
      references.fallback,
      references.tls13,
    ],
  },

  {
    code: 90,
    name: "user_canceled",
    description:
      "The handshake was canceled for a reason unrelated to a protocol failure.",
    applicableVersions: bothVersions,
    possibleCategories: [],
    possibleStages: [
      "UNKNOWN",
    ],
    diagnosticLimitations:
      "Cancellation does not independently establish a TLS configuration problem.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 109,
    name: "missing_extension",
    description:
      "A required TLS extension was absent from a handshake message.",
    applicableVersions: [
      "TLS 1.3",
    ],
    possibleCategories: [
      "PROTOCOL",
      "KEY_EXCHANGE",
      "SIGNATURE_ALGORITHM",
    ],
    possibleStages: [
      "CLIENT_HELLO",
      "SERVER_HELLO",
      "UNKNOWN",
    ],
    diagnosticLimitations:
      "The message and required extension must be identified separately.",
    references: [
      references.tls13,
    ],
  },

  {
    code: 110,
    name: "unsupported_extension",
    description:
      "A handshake message contained an extension that was not permitted in its context.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "PROTOCOL",
      "HANDSHAKE_SEQUENCE",
    ],
    possibleStages: [
      "CLIENT_HELLO",
      "SERVER_HELLO",
      "UNKNOWN",
    ],
    diagnosticLimitations:
      "Extension processing rules depend on protocol version and message context.",
    references: [
      references.tls12,
      references.tls13,
    ],
  },

  {
    code: 112,
    name: "unrecognized_name",
    description:
      "The server did not recognize the supplied server name indication.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "UNKNOWN",
    ],
    possibleStages: [
      "CLIENT_HELLO",
    ],
    diagnosticLimitations:
      "SNI routing and virtual host configuration must be examined. This is not equivalent to certificate hostname mismatch.",
    references: [
      references.sni,
      references.tls13,
    ],
  },

  {
    code: 116,
    name: "certificate_required",
    description:
      "The server required client certificate authentication but did not receive a client certificate.",
    applicableVersions: [
      "TLS 1.3",
    ],
    possibleCategories: [
      "CLIENT_AUTHENTICATION",
    ],
    possibleStages: [
      "CLIENT_AUTHENTICATION",
    ],
    diagnosticLimitations:
      "Client certificate selection and server authentication policy must be examined.",
    references: [
      references.tls13,
    ],
  },

  {
    code: 120,
    name: "no_application_protocol",
    description:
      "The server could not select an acceptable application protocol from the client's ALPN offer.",
    applicableVersions: bothVersions,
    possibleCategories: [
      "APPLICATION_PROTOCOL",
    ],
    possibleStages: [
      "APPLICATION_PROTOCOL_NEGOTIATION",
    ],
    diagnosticLimitations:
      "Both endpoint ALPN capabilities and selection policy are needed.",
    references: [
      references.alpn,
      references.tls13,
    ],
  },

];


// ==========================================
// 3. Registry Access
// ==========================================

export function getTLSAlerts():
  TLSAlertDefinition[] {

  return structuredClone(definitions);

}


export function normalizeAlertName(
  name: string
): string {

  return name
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, "_");

}


export function findTLSAlertByCode(
  code: number
): TLSAlertDefinition | undefined {

  if (
    !Number.isInteger(code) ||
    code < 0 ||
    code > 255
  ) {
    return undefined;
  }

  const definition = definitions.find(
    item => item.code === code
  );

  return definition
    ? structuredClone(definition)
    : undefined;

}


export function findTLSAlertByName(
  name: string
): TLSAlertDefinition | undefined {

  const normalized = normalizeAlertName(name);

  const definition = definitions.find(
    item => item.name === normalized
  );

  return definition
    ? structuredClone(definition)
    : undefined;

}


export function getTLSAlertsByVersion(
  version: TLSVersion
): TLSAlertDefinition[] {

  return structuredClone(
    definitions.filter(
      item =>
        item.applicableVersions.includes(version)
    )
  );

}


export function isAlertApplicable(
  code: number,
  version: TLSVersion
): boolean | undefined {

  const definition = findTLSAlertByCode(code);

  if (!definition) {
    return undefined;
  }

  return definition.applicableVersions.includes(
    version
  );

}


export function isNonFailureAlert(
  code: number
): boolean {

  return code === 0 || code === 90;

}


export function getTLSAlertRegistryReference() {

  return structuredClone(references.registry);

}
