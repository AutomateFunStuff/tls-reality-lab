
import type {
  CertificateScenario,
  CertificateHostnameResult,
} from "../types/certificate";


// ==========================================
// DNS hostname normalization
// ==========================================

function normalizeHostname(
  hostname: string
): string {

  return hostname
    .toLowerCase()
    .replace(/\.$/, "");

}


// ==========================================
// Validate ASCII DNS hostname
// ==========================================

function isValidDNSName(
  hostname: string
): boolean {

  if (
    hostname.length === 0 ||
    hostname.length > 253
  ) {
    return false;
  }

  // IP address matching is not implemented.

  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
    return false;
  }

  const labels = hostname.split(".");

  return labels.every(label =>
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
      .test(label)
  );

}


// ==========================================
// Match a DNS SAN against a hostname
// ==========================================

export function matchesDNSName(
  hostname: string,
  dnsSAN: string
): boolean {

  const normalizedHostname =
    normalizeHostname(hostname);

  const normalizedSAN =
    dnsSAN.toLowerCase();

  if (!isValidDNSName(normalizedHostname)) {
    return false;
  }


  // Exact DNS identity matching

  if (!normalizedSAN.includes("*")) {

    return (
      isValidDNSName(normalizedSAN) &&
      normalizedHostname === normalizedSAN
    );

  }


  // Only a complete leftmost wildcard
  // label is supported.

  if (!normalizedSAN.startsWith("*.")) {
    return false;
  }

  const suffix =
    normalizedSAN.slice(2);

  if (!isValidDNSName(suffix)) {
    return false;
  }

  const hostnameLabels =
    normalizedHostname.split(".");

  const sanLabels =
    normalizedSAN.split(".");


  // Conservative wildcard policy:
  // require at least three labels.

  if (sanLabels.length < 3) {
    return false;
  }


  // A wildcard matches exactly one label.

  if (
    hostnameLabels.length !==
    sanLabels.length
  ) {
    return false;
  }

  return (
    hostnameLabels.slice(1).join(".") ===
    suffix
  );

}


// ==========================================
// Assess certificate hostname identity
// ==========================================

export function assessCertificateHostname(
  scenario: CertificateScenario
): CertificateHostnameResult {

  const hostname =
    scenario.expectedHostname;


  // Client certificates require a separate
  // application identity policy.

  if (scenario.purpose === "CLIENT_AUTH") {

    return {
      hostname,
      status: "NOT_APPLICABLE",
      matchedSAN: null,
      description:
        "Server DNS hostname matching does not apply to this client certificate.",
    };

  }


  // Missing expected hostname

  if (!hostname) {

    return {
      hostname,
      status: "UNKNOWN",
      matchedSAN: null,
      description:
        "No expected hostname was provided.",
    };

  }


  // Unsupported or invalid hostname

  if (
    !isValidDNSName(
      normalizeHostname(hostname)
    )
  ) {

    return {
      hostname,
      status: "UNKNOWN",
      matchedSAN: null,
      description:
        "The expected identity is invalid or unsupported by this DNS-only assessment.",
    };

  }


  // Locate the leaf certificate

  const leafCertificates =
    scenario.chain.filter(
      certificate =>
        certificate.role === "LEAF"
    );

  if (leafCertificates.length !== 1) {

    return {
      hostname,
      status: "UNKNOWN",
      matchedSAN: null,
      description:
        "Exactly one leaf certificate is required for hostname assessment.",
    };

  }

  const leaf = leafCertificates[0];


  // Extract DNS SAN entries

  const dnsSANs =
    leaf.subjectAlternativeNames.filter(
      san => san.type === "DNS"
    );


  // Common Name fallback is not supported.

  if (dnsSANs.length === 0) {

    return {
      hostname,
      status: "FAIL",
      matchedSAN: null,
      description:
        "The certificate contains no DNS Subject Alternative Name. Common Name fallback is not supported.",
    };

  }


  // Search for a matching DNS SAN

  const matchingSAN =
    dnsSANs.find(san =>
      matchesDNSName(
        hostname,
        san.value
      )
    );

  if (matchingSAN) {

    return {
      hostname,
      status: "PASS",
      matchedSAN: matchingSAN.value,
      description:
        "The expected hostname matches a DNS Subject Alternative Name in the leaf certificate metadata.",
    };

  }


  // Hostname mismatch

  return {
    hostname,
    status: "FAIL",
    matchedSAN: null,
    description:
      "The expected hostname does not match any DNS Subject Alternative Name in the leaf certificate metadata.",
  };

}
