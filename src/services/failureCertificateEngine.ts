import type {
  FailureScenario,
  FailureRootCause,
  FailureReference,
  FailureCategory,
  FailureStage,
  EvidenceSource,
  CertificateFailureMetadata,
} from "../types/failureIntelligence";

import type {
  Endpoint,
} from "../types/handshake";


// ==========================================
// 1. Technical References
// ==========================================

const references = {

  tls13: {
    title: "RFC 8446 - Certificate Authentication",
    url: "https://www.rfc-editor.org/rfc/rfc8446#section-4.4.2",
    section: "4.4.2",
  },

  tls12: {
    title: "RFC 5246 - TLS 1.2",
    url: "https://www.rfc-editor.org/rfc/rfc5246#section-7.4",
    section: "7.4",
  },

  validity: {
    title: "RFC 5280 - Certificate Validity",
    url: "https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5",
    section: "4.1.2.5",
  },

  trust: {
    title: "RFC 5280 - Certification Path Validation",
    url: "https://www.rfc-editor.org/rfc/rfc5280#section-6",
    section: "6",
  },

  identity: {
    title: "RFC 9525 - Service Identity in TLS",
    url: "https://www.rfc-editor.org/rfc/rfc9525",
  },

};


// ==========================================
// 2. Root Cause Factory
// ==========================================

interface CertificateFindingInput {

  id: string;

  title: string;

  endpoint: Endpoint;

  description: string;

  expectedValue: string;

  reportedValue: string;

  references: FailureReference[];

  source?: EvidenceSource;

  supported?: boolean;

}


function createCertificateFinding(
  input: CertificateFindingInput
): FailureRootCause {

  const supported =
    input.supported ?? true;

  const category: FailureCategory =
    input.endpoint === "SERVER"
      ? "CERTIFICATE"
      : "CLIENT_AUTHENTICATION";

  const stage: FailureStage =
    input.endpoint === "SERVER"
      ? "SERVER_AUTHENTICATION"
      : "CLIENT_AUTHENTICATION";

  return {

    id: input.id,

    title: input.title,

    category,

    stage,

    severity: supported
      ? "HIGH"
      : "INFO",

    confidence: supported
      ? "HIGH"
      : "UNKNOWN",

    status: supported
      ? "SUPPORTED_BY_METADATA"
      : "INSUFFICIENT_EVIDENCE",

    description: input.description,

    evidence: [

      {
        id: `${input.id}-evidence`,

        source:
          input.source ?? "CERTIFICATE_METADATA",

        status: supported
          ? "SUPPORTS"
          : "INCONCLUSIVE",

        description: input.description,

        expectedValue: input.expectedValue,

        reportedValue: input.reportedValue,
      },

    ],

    references:
      structuredClone(input.references),

  };

}


// ==========================================
// 3. Certificate Validity
// ==========================================

export function assessCertificateValidityFailure(
  certificate: CertificateFailureMetadata,
  endpoint: Endpoint
): FailureRootCause | null {

  if (certificate.presence !== "PRESENT") {
    return null;
  }

  const owner = endpoint.toLowerCase();

  if (certificate.validity === "VALID") {
    return null;
  }

  if (certificate.validity === "UNKNOWN") {

    return createCertificateFinding({

      id: `${owner}-certificate-validity-unknown`,

      title: "Certificate Validity Unknown",

      endpoint,

      description:
        "Certificate validity information is unavailable.",

      expectedValue: "VALID",

      reportedValue: "UNKNOWN",

      references: [references.validity],

      supported: false,

    });

  }

  const expired =
    certificate.validity === "EXPIRED";

  return createCertificateFinding({

    id: expired
      ? `${owner}-certificate-expired`
      : `${owner}-certificate-not-yet-valid`,

    title: expired
      ? "Expired Certificate"
      : "Certificate Not Yet Valid",

    endpoint,

    description: expired
      ? `The reported ${owner} certificate has expired.`
      : `The reported ${owner} certificate is not yet valid.`,

    expectedValue: "VALID",

    reportedValue: certificate.validity,

    references: [references.validity],

  });

}


// ==========================================
// 4. Certificate Trust
// ==========================================

export function assessCertificateTrustFailure(
  certificate: CertificateFailureMetadata,
  endpoint: Endpoint
): FailureRootCause | null {

  if (certificate.presence !== "PRESENT") {
    return null;
  }

  if (certificate.trust === "TRUSTED") {
    return null;
  }

  const owner = endpoint.toLowerCase();

  const untrusted =
    certificate.trust === "UNTRUSTED";

  return createCertificateFinding({

    id: untrusted
      ? `${owner}-certificate-untrusted`
      : `${owner}-certificate-trust-unknown`,

    title: untrusted
      ? "Untrusted Certificate"
      : "Certificate Trust Unknown",

    endpoint,

    description: untrusted
      ? `The reported ${owner} certificate could not be accepted by the validating endpoint.`
      : "Certificate trust information is unavailable.",

    expectedValue: "TRUSTED",

    reportedValue: certificate.trust,

    references: [references.trust],

    supported: untrusted,

  });

}


// ==========================================
// 5. Server Certificate Identity
// ==========================================

export function assessServerIdentityFailure(
  scenario: FailureScenario
): FailureRootCause | null {

  const certificate =
    scenario.serverCertificate;

  if (certificate.presence !== "PRESENT") {
    return null;
  }

  if (
    certificate.identity === "MATCHED" ||
    certificate.identity === "NOT_APPLICABLE"
  ) {
    return null;
  }

  const mismatch =
    certificate.identity === "MISMATCH";

  return createCertificateFinding({

    id: mismatch
      ? "server-certificate-identity-mismatch"
      : "server-certificate-identity-unknown",

    title: mismatch
      ? "Server Certificate Identity Mismatch"
      : "Server Certificate Identity Unknown",

    endpoint: "SERVER",

    description: mismatch
      ? "The reported server certificate identity does not match the expected service identity."
      : "Server certificate identity validation information is unavailable.",

    expectedValue: "MATCHED",

    reportedValue: certificate.identity,

    references: [references.identity],

    supported: mismatch,

  });

}


// ==========================================
// 6. Required Client Certificate
// ==========================================

export function assessClientCertificatePresence(
  scenario: FailureScenario
): FailureRootCause | null {

  if (
    scenario.clientAuthenticationPolicy !==
    "REQUIRED"
  ) {
    return null;
  }

  const presence =
    scenario.clientCertificate.presence;

  if (presence === "PRESENT") {
    return null;
  }

  const absent = presence === "ABSENT";

  const finding = createCertificateFinding({

    id: absent
      ? "required-client-certificate-missing"
      : "required-client-certificate-unknown",

    title: absent
      ? "Missing Required Client Certificate"
      : "Required Client Certificate Presence Unknown",

    endpoint: "CLIENT",

    description: absent
      ? "The server requires client certificate authentication, but no client certificate was reported."
      : "Client authentication is required, but certificate presence is unknown.",

    expectedValue: "PRESENT",

    reportedValue: presence,

    references: [
      references.tls12,
      references.tls13,
    ],

    supported: absent,

  });

  finding.evidence.push({

    id: `${finding.id}-policy`,

    source: "AUTHENTICATION_POLICY",

    status: "SUPPORTS",

    description:
      "The reported server policy requires client certificate authentication.",

    expectedValue: "REQUIRED",

    reportedValue:
      scenario.clientAuthenticationPolicy,

  });

  return finding;

}


// ==========================================
// 7. Authentication Stage Detection
// ==========================================

export function hasReachedCertificateStage(
  scenario: FailureScenario,
  endpoint: Endpoint
): boolean {

  return scenario.messages.some(
    message =>
      message.name === "Certificate" &&
      message.sender === endpoint
  );

}


// ==========================================
// 8. Server Certificate Assessment
// ==========================================

export function assessServerCertificateFailures(
  scenario: FailureScenario
): FailureRootCause[] {

  if (
    !hasReachedCertificateStage(
      scenario,
      "SERVER"
    )
  ) {
    return [];
  }

  const findings = [

    assessCertificateValidityFailure(
      scenario.serverCertificate,
      "SERVER"
    ),

    assessCertificateTrustFailure(
      scenario.serverCertificate,
      "SERVER"
    ),

    assessServerIdentityFailure(scenario),

  ];

  return findings.filter(
    (finding): finding is FailureRootCause =>
      finding !== null
  );

}


// ==========================================
// 9. Client Certificate Assessment
// ==========================================

export function assessClientCertificateFailures(
  scenario: FailureScenario
): FailureRootCause[] {

  if (
    scenario.clientAuthenticationPolicy ===
    "NOT_REQUESTED"
  ) {
    return [];
  }

  if (
    !hasReachedCertificateStage(
      scenario,
      "CLIENT"
    )
  ) {
    return [];
  }

  const presence =
    assessClientCertificatePresence(scenario);

  if (presence) {
    return [presence];
  }

  const findings = [

    assessCertificateValidityFailure(
      scenario.clientCertificate,
      "CLIENT"
    ),

    assessCertificateTrustFailure(
      scenario.clientCertificate,
      "CLIENT"
    ),

  ];

  return findings.filter(
    (finding): finding is FailureRootCause =>
      finding !== null
  );

}


// ==========================================
// 10. Consolidated Certificate Assessment
// ==========================================

export function assessCertificateFailures(
  scenario: FailureScenario
): FailureRootCause[] {

  return [

    ...assessServerCertificateFailures(
      scenario
    ),

    ...assessClientCertificateFailures(
      scenario
    ),

  ];

}
