import type {
  PQCScenario,
  PQCMigrationRecommendation,
  PQCMigrationPriority,
  PQCMigrationTarget,
} from "../types/pqcIntelligence";

import {
  assessPQCKeyEstablishment,
} from "./pqcKeyEstablishmentEngine";

import {
  assessPQCServerAuthentication,
  assessPQCClientAuthentication,
} from "./pqcHandshakeAuthenticationEngine";

import {
  assessPQCServerCertificateChain,
  assessPQCClientCertificateChain,
} from "./pqcCertificateChainEngine";

import {
  assessPQCQuantumExposure,
} from "./pqcQuantumExposureEngine";


// ==========================================
// 1. Standards References
// ==========================================

const REFERENCES = {

  nist: {
    title: "NIST Post-Quantum Cryptography",
    url: "https://csrc.nist.gov/projects/post-quantum-cryptography",
  },

  mlkem: {
    title: "NIST FIPS 203 - ML-KEM",
    url: "https://csrc.nist.gov/pubs/fips/203/final",
  },

  mldsa: {
    title: "NIST FIPS 204 - ML-DSA",
    url: "https://csrc.nist.gov/pubs/fips/204/final",
  },

  tls: {
    title: "RFC 8446 - TLS 1.3",
    url: "https://www.rfc-editor.org/rfc/rfc8446",
  },

  pki: {
    title: "RFC 5280 - Certificate Profile",
    url: "https://www.rfc-editor.org/rfc/rfc5280",
  },

  iana: {
    title: "IANA TLS Parameters",
    url: "https://www.iana.org/assignments/tls-parameters/",
  },

};


// ==========================================
// 2. Recommendation Factory
// ==========================================

function recommendation(
  id: string,
  title: string,
  priority: PQCMigrationPriority,
  target: PQCMigrationTarget,
  description: string,
  validationSteps: string[],
  securityConsiderations: string[],
  references: PQCMigrationRecommendation["references"]
): PQCMigrationRecommendation {

  return structuredClone({

    id,
    title,
    priority,
    target,
    description,
    validationSteps,
    securityConsiderations,
    references,

  });

}


// ==========================================
// 3. Endpoint Recommendation Catalog
// ==========================================

export function getPQCMigrationCatalog():
  PQCMigrationRecommendation[] {

  return [

    recommendation(

      "resolve-assessment-failures",

      "Resolve failed assessment checks",

      "IMMEDIATE",

      "BOTH",

      "One or more assessment checks failed. Resolve reported validation failures or contradictory metadata before relying on readiness conclusions.",

      [
        "Review failed assessment findings.",
        "Verify reported negotiation metadata.",
        "Review certificate validation results.",
        "Repeat the assessment.",
      ],

      [
        "Do not disable certificate validation.",
        "Do not weaken existing TLS security policy.",
        "An assessment failure does not establish a security incident.",
      ],

      [REFERENCES.tls, REFERENCES.pki]

    ),

    recommendation(

      "complete-negotiation-evidence",

      "Complete missing negotiation evidence",

      "HIGH",

      "BOTH",

      "Available metadata is insufficient to establish quantum confidentiality readiness.",

      [
        "Verify the negotiated TLS version.",
        "Identify the selected key establishment group.",
        "Verify handshake completion.",
        "Review algorithm registry coverage.",
        "Repeat controlled handshake tests where appropriate.",
      ],

      [
        "Unknown does not mean unsupported.",
        "An unsuccessful probe does not prove lack of algorithm support.",
      ],

      [REFERENCES.tls, REFERENCES.iana]

    ),

    recommendation(

      "evaluate-hybrid-key-establishment",

      "Evaluate hybrid PQC key establishment",

      "HIGH",

      "BOTH",

      "Classical key establishment retains potential future quantum confidentiality exposure. Evaluate compatible hybrid TLS alternatives.",

      [
        "Verify TLS 1.3 availability.",
        "Evaluate standardized hybrid group support.",
        "Test client and server interoperability.",
        "Measure handshake performance.",
        "Validate existing security requirements.",
      ],

      [
        "Preserve certificate authentication.",
        "Do not force unsupported algorithms.",
        "Conditional mitigation is not a security guarantee.",
      ],

      [
        REFERENCES.nist,
        REFERENCES.mlkem,
        REFERENCES.iana,
      ]

    ),

    recommendation(

      "investigate-classical-selection",

      "Investigate classical group selection",

      "HIGH",

      "BOTH",

      "The reported negotiation selected a classical group despite reported hybrid capabilities.",

      [
        "Review offered key establishment groups.",
        "Review algorithm preferences.",
        "Evaluate HelloRetryRequest behavior.",
        "Repeat controlled negotiation tests.",
      ],

      [
        "Classical selection does not prove a downgrade attack.",
        "Distinguish supported algorithms from negotiated algorithms.",
      ],

      [REFERENCES.tls, REFERENCES.iana]

    ),

    recommendation(

      "migrate-server-authentication",

      "Evaluate PQC server authentication",

      "NORMAL",

      "SERVER",

      "Reported server authentication retains classical signature algorithm dependencies.",

      [
        "Identify the server public-key algorithm.",
        "Review negotiated signature schemes.",
        "Evaluate standardized PQC signature algorithms.",
        "Verify TLS implementation compatibility.",
        "Test certificate rotation.",
      ],

      [
        "ML-KEM is not a signature algorithm.",
        "Preserve certificate trust and identity validation.",
        "Algorithm standardization does not guarantee TLS support.",
      ],

      [
        REFERENCES.nist,
        REFERENCES.mldsa,
        REFERENCES.iana,
      ]

    ),

    recommendation(

      "migrate-client-authentication",

      "Evaluate PQC client authentication",

      "NORMAL",

      "CLIENT",

      "Reported mutual TLS authentication retains classical client signature dependencies.",

      [
        "Review reported client certificate algorithms.",
        "Evaluate supported PQC signature schemes.",
        "Verify mutual TLS compatibility.",
        "Validate certificate trust and authorization.",
      ],

      [
        "Do not disable required client authentication.",
        "Client authentication cannot be fully assessed without appropriate evidence.",
      ],

      [
        REFERENCES.tls,
        REFERENCES.mldsa,
        REFERENCES.pki,
      ]

    ),

    recommendation(

      "evaluate-certificate-chain-migration",

      "Evaluate PQC certificate chain migration",

      "NORMAL",

      "CERTIFICATE_AUTHORITY",

      "The reported certificate path contains classical algorithm dependencies.",

      [
        "Review available leaf certificate algorithms.",
        "Review available issuing certificate algorithms.",
        "Identify classical certificate signatures.",
        "Evaluate compatible PQC certificate alternatives.",
        "Validate certificate path compatibility.",
      ],

      [
        "Replacing a leaf certificate alone may not eliminate classical dependencies.",
        "Preserve trust and certificate lifecycle controls.",
        "Do not assume unobserved certificate authority capabilities.",
      ],

      [
        REFERENCES.nist,
        REFERENCES.mldsa,
        REFERENCES.pki,
      ]

    ),

    recommendation(

      "verify-server-signature-binding",

      "Verify server TLS signature binding",

      "HIGH",

      "SERVER",

      "The local registry does not establish the reported server signature scheme as a supported standardized TLS binding.",

      [
        "Review authoritative TLS signature registries.",
        "Verify applicable standards.",
        "Verify implementation compatibility.",
        "Repeat controlled interoperability tests.",
      ],

      [
        "An unverified registry entry does not prove lack of endpoint support.",
        "Separate algorithm recognition from negotiated support.",
      ],

      [REFERENCES.iana, REFERENCES.mldsa]

    ),

    recommendation(

      "verify-client-signature-binding",

      "Verify client TLS signature binding",

      "HIGH",

      "CLIENT",

      "The local registry does not establish the reported client signature scheme as a supported standardized TLS binding.",

      [
        "Review authoritative TLS signature identifiers.",
        "Review reported client signature metadata.",
        "Verify applicable TLS requirements.",
        "Validate mutual TLS interoperability.",
      ],

      [
        "Do not bypass client certificate validation.",
        "Preserve unknown results when evidence is incomplete.",
      ],

      [REFERENCES.iana, REFERENCES.tls]

    ),

    recommendation(

      "validate-rsa-parameters",

      "Validate RSA authentication parameters",

      "NORMAL",

      "BOTH",

      "RSA authentication compatibility remains conditional because relevant key encoding or signature restrictions are not fully established.",

      [
        "Review reported RSA public-key encoding.",
        "Review RSA-PSS parameter restrictions.",
        "Verify applicable TLS signature schemes.",
        "Validate authentication compatibility.",
      ],

      [
        "Algorithm-family matching is not complete verification.",
        "Preserve existing authentication controls.",
      ],

      [REFERENCES.tls, REFERENCES.pki]

    ),

    recommendation(

      "maintain-pqc-regression-testing",

      "Maintain PQC interoperability testing",

      "INFORMATIONAL",

      "BOTH",

      "The modeled negotiation supports conditional quantum confidentiality mitigation. Continue compatibility and security validation.",

      [
        "Repeat controlled TLS negotiation tests.",
        "Review algorithm preference changes.",
        "Monitor standards and implementation updates.",
        "Repeat validation after software upgrades.",
      ],

      [
        "Conditional mitigation is not a guarantee of confidentiality.",
        "Continue independent authentication assessment.",
      ],

      [REFERENCES.nist, REFERENCES.mlkem]

    ),

    recommendation(

      "complete-certificate-evidence",

      "Complete certificate assessment evidence",

      "HIGH",

      "BOTH",

      "Available certificate metadata does not establish complete certificate chain readiness.",

      [
        "Review available certificate chain metadata.",
        "Verify reported trust validation.",
        "Verify reported identity validation.",
        "Identify missing certificate algorithm information.",
      ],

      [
        "Do not assume missing certificates are trusted.",
        "Do not claim complete PKI readiness from incomplete evidence.",
      ],

      [REFERENCES.pki, REFERENCES.tls]

    ),

  ];

}


// ==========================================
// 4. Recommendation Ranking
// ==========================================

const PRIORITY_RANK:
  Record<PQCMigrationPriority, number> = {

  IMMEDIATE: 0,
  HIGH: 1,
  NORMAL: 2,
  INFORMATIONAL: 3,

};

export function rankPQCMigrationRecommendations(
  items: PQCMigrationRecommendation[]
): PQCMigrationRecommendation[] {

  return structuredClone(items).sort(

    (a, b) =>

      PRIORITY_RANK[a.priority] -
      PRIORITY_RANK[b.priority] ||

      a.id.localeCompare(b.id)

  );

}


// ==========================================
// 5. Recommendation Deduplication
// ==========================================

export function deduplicatePQCMigrationRecommendations(
  items: PQCMigrationRecommendation[]
): PQCMigrationRecommendation[] {

  const unique = new Map<
    string,
    PQCMigrationRecommendation
  >();

  for (const item of items) {

    const existing = unique.get(item.id);

    if (

      !existing ||

      PRIORITY_RANK[item.priority] <
      PRIORITY_RANK[existing.priority]

    ) {

      unique.set(
        item.id,
        structuredClone(item)
      );

    }

  }

  return rankPQCMigrationRecommendations(
    [...unique.values()]
  );

}


// ==========================================
// 6. Endpoint Migration Assessment
// ==========================================

export function generatePQCMigrationRecommendations(
  scenario: PQCScenario
): PQCMigrationRecommendation[] {

  const catalog = new Map(

    getPQCMigrationCatalog().map(
      item => [item.id, item]
    )

  );

  const recommendations:
    PQCMigrationRecommendation[] = [];

  function add(id: string): void {

    const item = catalog.get(id);

    if (item) {
      recommendations.push(item);
    }

  }

  const key =
    assessPQCKeyEstablishment(scenario);

  const exposure =
    assessPQCQuantumExposure(scenario);

  const serverAuth =
    assessPQCServerAuthentication(scenario);

  const clientAuth =
    assessPQCClientAuthentication(scenario);

  const serverChain =
    assessPQCServerCertificateChain(scenario);

  const clientChain =
    assessPQCClientCertificateChain(scenario);

  const findings = [

    ...key.findings,
    ...serverAuth.findings,
    ...clientAuth.findings,
    ...serverChain.findings,
    ...clientChain.findings,

  ];


  // Failed checks block migration conclusions.

  if (
    findings.some(
      item => item.status === "FAIL"
    )
  ) {

    add("resolve-assessment-failures");

    return deduplicatePQCMigrationRecommendations(
      recommendations
    );

  }


  // Quantum confidentiality assessment.

  switch (exposure.confidentiality.exposure) {

    case "POTENTIAL_EXPOSURE":

      add("evaluate-hybrid-key-establishment");

      break;

    case "UNKNOWN":

      add("complete-negotiation-evidence");

      break;

    case "CONDITIONALLY_MITIGATED_BY_HYBRID":
    case "CONDITIONALLY_MITIGATED_BY_PQC":

      add("maintain-pqc-regression-testing");

      break;

  }


  // Classical group selection.

  if (
    exposure.confidentiality.classicalSelectionWarning
  ) {

    add("investigate-classical-selection");

  }


  // Server authentication dependencies.

  if (

    serverAuth.reportedClassification ===
      "CLASSICAL" &&

    (
      serverAuth.compatibility === "MATCHED" ||
      serverAuth.compatibility === "CONDITIONAL"
    )

  ) {

    add("migrate-server-authentication");

  }


  // Client authentication dependencies.

  if (

    clientAuth.readiness !== "NOT_APPLICABLE" &&

    clientAuth.reportedClassification ===
      "CLASSICAL" &&

    (
      clientAuth.compatibility === "MATCHED" ||
      clientAuth.compatibility === "CONDITIONAL"
    )

  ) {

    add("migrate-client-authentication");

  }


  // Certificate chain dependencies.

  if (

    serverChain.readiness === "CLASSICAL_ONLY" ||

    serverChain.readiness === "PARTIALLY_READY" ||

    clientChain.readiness === "CLASSICAL_ONLY" ||

    clientChain.readiness === "PARTIALLY_READY"

  ) {

    add("evaluate-certificate-chain-migration");

  }


  // Incomplete certificate evidence.

  if (

    serverChain.readiness === "UNKNOWN" ||

    clientChain.readiness === "UNKNOWN"

  ) {

    add("complete-certificate-evidence");

  }


  // Server TLS signature binding.

  if (

    serverAuth.findings.some(
      item =>
        item.id === "server-signature-binding" &&
        item.status === "UNKNOWN"
    )

  ) {

    add("verify-server-signature-binding");

  }


  // Client TLS signature binding.

  if (

    clientAuth.readiness !== "NOT_APPLICABLE" &&

    clientAuth.findings.some(
      item =>
        item.id === "client-signature-binding" &&
        item.status === "UNKNOWN"
    )

  ) {

    add("verify-client-signature-binding");

  }


  // Conditional RSA compatibility.

  if (

    (
      serverAuth.reportedClassification ===
        "CLASSICAL" &&

      serverAuth.compatibility === "CONDITIONAL" &&

      scenario.negotiation.serverSignatureScheme
        ?.toLowerCase().startsWith("rsa_")
    ) ||

    (
      clientAuth.readiness !== "NOT_APPLICABLE" &&

      clientAuth.reportedClassification ===
        "CLASSICAL" &&

      clientAuth.compatibility === "CONDITIONAL" &&

      scenario.negotiation.clientSignatureScheme
        ?.toLowerCase().startsWith("rsa_")
    )

  ) {

    add("validate-rsa-parameters");

  }

  return deduplicatePQCMigrationRecommendations(
    recommendations
  );

}
