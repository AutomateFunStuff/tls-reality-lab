import type {
  PQCScenario,
  PQCFinding,
  PQCEvidence,
  PQCClassification,
  PQCReadinessStatus,
  PQCDeploymentMode,
  PQCReference,
} from "../types/pqcIntelligence";

import {
  findPQCAlgorithm,
  findPQCTLSBinding,
  normalizePQCAlgorithmName,
} from "../data/pqcAlgorithms";


// ==========================================
// 1. Assessment Result
// ==========================================

export interface PQCKeyEstablishmentResult {

  selectedGroup: string | null;

  reportedClassification: PQCClassification;

  readiness: PQCReadinessStatus;

  deploymentMode: PQCDeploymentMode;

  findings: PQCFinding[];

  limitations: string[];

}


// ==========================================
// 2. Technical References
// ==========================================

const tlsReference: PQCReference = {

  title: "RFC 8446 - TLS 1.3",

  url: "https://www.rfc-editor.org/rfc/rfc8446",

};

const registryReference: PQCReference = {

  title: "IANA TLS Parameters",

  url: "https://www.iana.org/assignments/tls-parameters/",

};


// ==========================================
// 3. Diagnostic Finding Factory
// ==========================================

function createFinding(
  id: string,
  title: string,
  status: PQCFinding["status"],
  description: string,
  evidence: PQCEvidence[],
  references: PQCReference[] = [
    tlsReference,
    registryReference,
  ]
): PQCFinding {

  return {

    id,

    title,

    category: "KEY_ESTABLISHMENT",

    status,

    severity:
      status === "FAIL"
        ? "HIGH"
        : status === "WARNING"
          ? "MEDIUM"
          : "INFO",

    confidence:
      status === "UNKNOWN"
        ? "UNKNOWN"
        : "HIGH",

    description,

    evidence,

    references,

  };

}


// ==========================================
// 4. Evidence Factory
// ==========================================

function createEvidence(
  id: string,
  source: PQCEvidence["source"],
  status: PQCEvidence["status"],
  description: string,
  reportedValue: string | null
): PQCEvidence {

  return {

    id,

    source,

    status,

    description,

    reportedValue,

  };

}


// ==========================================
// 5. Exact Identifier Matching
// ==========================================

function containsIdentifier(
  values: string[],
  selected: string
): boolean {

  const normalized =
    normalizePQCAlgorithmName(selected);

  return values.some(
    value =>
      normalizePQCAlgorithmName(value)
        === normalized
  );

}


// ==========================================
// 6. Protocol Validation
// ==========================================

export function assessPQCProtocol(
  scenario: PQCScenario
): PQCFinding {

  const protocol =
    scenario.negotiation.protocol;

  if (protocol === null) {

    return createFinding(

      "pqc-protocol",

      "TLS protocol validation",

      "UNKNOWN",

      "The negotiated TLS protocol is unknown.",

      [],

    );

  }

  if (protocol !== "TLS 1.3") {

    return createFinding(

      "pqc-protocol",

      "TLS protocol validation",

      "UNKNOWN",

      "This PQC assessment engine currently supports TLS 1.3 only.",

      [
        createEvidence(
          "pqc-protocol-reported",
          "NEGOTIATION_METADATA",
          "INCONCLUSIVE",
          "Protocol outside the supported assessment scope.",
          protocol
        ),
      ],

    );

  }

  const evidence: PQCEvidence[] = [];

  for (const [name, capabilities] of [

    ["client", scenario.clientCapabilities],

    ["server", scenario.serverCapabilities],

  ] as const) {

    const protocols =
      capabilities.supportedProtocols;

    const status =
      protocols === null
        ? "INCONCLUSIVE"
        : protocols.includes(protocol)
          ? "SUPPORTS"
          : "CONTRADICTS";

    evidence.push(

      createEvidence(

        `pqc-protocol-${name}`,

        name === "client"
          ? "CLIENT_CAPABILITIES"
          : "SERVER_CAPABILITIES",

        status,

        `${name} reported protocol capabilities.`,

        protocols?.join(", ") ?? null

      )

    );

  }

  const contradicted = evidence.some(
    item => item.status === "CONTRADICTS"
  );

  const unknown = evidence.some(
    item => item.status === "INCONCLUSIVE"
  );

  return createFinding(

    "pqc-protocol",

    "TLS protocol validation",

    contradicted
      ? "FAIL"
      : unknown
        ? "UNKNOWN"
        : "PASS",

    contradicted
      ? "The negotiated protocol contradicts endpoint capabilities."
      : unknown
        ? "Endpoint protocol capabilities are incomplete."
        : "TLS 1.3 is consistent with reported endpoint capabilities.",

    evidence

  );

}


// ==========================================
// 7. Selected Group Recognition
// ==========================================

export function assessPQCSelectedGroup(
  scenario: PQCScenario
): PQCFinding {

  const group =
    scenario.negotiation.selectedGroup;

  const algorithm = group === null
    ? undefined
    : findPQCAlgorithm(
        group,
        "KEY_ESTABLISHMENT"
      );

  return createFinding(

    "pqc-selected-group",

    "Selected key establishment group",

    algorithm ? "PASS" : "UNKNOWN",

    algorithm
      ? `The reported group is classified as ${algorithm.classification}.`
      : "The reported group is missing or not recognized.",

    [

      createEvidence(

        "pqc-selected-group-reported",

        "NEGOTIATION_METADATA",

        algorithm
          ? "SUPPORTS"
          : "INCONCLUSIVE",

        "Reported group identifier.",

        group

      ),

    ],

    algorithm?.references

  );

}


// ==========================================
// 8. TLS Binding Validation
// ==========================================

export function assessPQCGroupBinding(
  scenario: PQCScenario
): PQCFinding {

  const group =
    scenario.negotiation.selectedGroup;

  const binding = group === null
    ? undefined
    : findPQCTLSBinding(
        group,
        "SUPPORTED_GROUP"
      );

  const algorithm = group === null
    ? undefined
    : findPQCAlgorithm(
        group,
        "KEY_ESTABLISHMENT"
      );

  const bindingConsistent =
    binding !== undefined &&
    algorithm !== undefined &&
    binding.algorithmId === algorithm.id;

  const verified =
    bindingConsistent &&
    binding.standardizationStatus
      === "STANDARDIZED";

  return createFinding(

    "pqc-group-binding",

    "TLS group binding validation",

    verified ? "PASS" : "UNKNOWN",

    verified
      ? "The group has a matching standardized TLS binding in the local registry."
      : "A standardized TLS binding has not been established by the local registry.",

    [

      createEvidence(

        "pqc-group-binding-status",

        "ALGORITHM_REGISTRY",

        verified
          ? "SUPPORTS"
          : "INCONCLUSIVE",

        "Local TLS binding standardization metadata.",

        binding?.standardizationStatus ?? null

      ),

    ],

    binding?.references

  );

}


// ==========================================
// 9. Endpoint Group Capability Validation
// ==========================================

export function assessPQCGroupCapabilities(
  scenario: PQCScenario
): PQCFinding {

  const group =
    scenario.negotiation.selectedGroup;

  const evidence: PQCEvidence[] = [];

  for (const [name, capabilities] of [

    ["client", scenario.clientCapabilities],

    ["server", scenario.serverCapabilities],

  ] as const) {

    const groups =
      capabilities.supportedGroups;

    const status =
      group === null ||
      group.trim() === "" ||
      groups === null

        ? "INCONCLUSIVE"

        : containsIdentifier(groups, group)

          ? "SUPPORTS"

          : "CONTRADICTS";

    evidence.push(

      createEvidence(

        `pqc-group-capability-${name}`,

        name === "client"
          ? "CLIENT_CAPABILITIES"
          : "SERVER_CAPABILITIES",

        status,

        `${name} reported supported groups.`,

        groups?.join(", ") ?? null

      )

    );

  }

  const contradicted = evidence.some(
    item => item.status === "CONTRADICTS"
  );

  const unknown = evidence.some(
    item => item.status === "INCONCLUSIVE"
  );

  return createFinding(

    "pqc-group-capabilities",

    "Endpoint group capability validation",

    contradicted
      ? "FAIL"
      : unknown
        ? "UNKNOWN"
        : "PASS",

    contradicted
      ? "The selected group contradicts reported endpoint capabilities."
      : unknown
        ? "Endpoint group capability evidence is incomplete."
        : "Both endpoints report support for the selected group.",

    evidence

  );

}


// ==========================================
// 10. Handshake Completion Validation
// ==========================================

export function assessPQCHandshakeCompletion(
  scenario: PQCScenario
): PQCFinding {

  const completed =
    scenario.negotiation.handshakeCompleted;

  return createFinding(

    "pqc-handshake-completion",

    "Handshake completion",

    completed === true
      ? "PASS"
      : completed === false
        ? "FAIL"
        : "UNKNOWN",

    completed === true
      ? "The simulation reports a completed handshake."
      : completed === false
        ? "The simulation reports an unsuccessful handshake."
        : "Handshake completion is unknown.",

    [

      createEvidence(

        "pqc-handshake-completion-reported",

        "NEGOTIATION_METADATA",

        completed === true
          ? "SUPPORTS"
          : completed === false
            ? "CONTRADICTS"
            : "INCONCLUSIVE",

        "Reported handshake completion state.",

        completed === null
          ? null
          : String(completed)

      ),

    ]

  );

}


// ==========================================
// 11. Classical Selection Detection
// ==========================================

export function assessClassicalSelection(
  scenario: PQCScenario
): PQCFinding {

  const group =
    scenario.negotiation.selectedGroup;

  const algorithm = group === null
    ? undefined
    : findPQCAlgorithm(
        group,
        "KEY_ESTABLISHMENT"
      );

  if (algorithm?.classification !== "CLASSICAL") {

    return createFinding(

      "pqc-classical-selection",

      "Classical selection assessment",

      "NOT_APPLICABLE",

      "No recognized classical group was reported.",

      []

    );

  }

  const clientGroups =
    scenario.clientCapabilities.supportedGroups;

  const serverGroups =
    scenario.serverCapabilities.supportedGroups;

  if (
    clientGroups === null ||
    serverGroups === null
  ) {

    return createFinding(

      "pqc-classical-selection",

      "Classical selection assessment",

      "UNKNOWN",

      "Common hybrid capability cannot be determined.",

      []

    );

  }

  const commonHybridGroups = [

    ...new Set(

      clientGroups

        .filter(candidate =>

          containsIdentifier(
            serverGroups,
            candidate
          ) &&

          findPQCAlgorithm(
            candidate,
            "KEY_ESTABLISHMENT"
          )?.classification === "HYBRID" &&

          findPQCTLSBinding(
            candidate,
            "SUPPORTED_GROUP"
          )?.standardizationStatus === "STANDARDIZED"

        )

        .map(normalizePQCAlgorithmName)

    ),

  ];

  return createFinding(

    "pqc-classical-selection",

    "Classical selection assessment",

    commonHybridGroups.length > 0
      ? "WARNING"
      : "NOT_APPLICABLE",

    commonHybridGroups.length > 0
      ? "A classical group was selected despite common reported hybrid capability. The reason for selection is unknown."
      : "No common standardized hybrid group was identified.",

    [

      createEvidence(

        "pqc-common-hybrid-groups",

        "NEGOTIATION_METADATA",

        commonHybridGroups.length > 0
          ? "SUPPORTS"
          : "INCONCLUSIVE",

        "Common hybrid groups derived from reported endpoint capabilities.",

        commonHybridGroups.join(", ") || null

      ),

    ]

  );

}


// ==========================================
// 12. Consolidated Assessment
// ==========================================

export function assessPQCKeyEstablishment(
  scenario: PQCScenario
): PQCKeyEstablishmentResult {

  const selectedGroup =
    scenario.negotiation.selectedGroup;

  const algorithm =
    selectedGroup === null

      ? undefined

      : findPQCAlgorithm(
          selectedGroup,
          "KEY_ESTABLISHMENT"
        );

  const reportedClassification =
    algorithm?.classification ?? "UNKNOWN";

  const requiredFindings = [

    assessPQCProtocol(scenario),

    assessPQCSelectedGroup(scenario),

    assessPQCGroupBinding(scenario),

    assessPQCGroupCapabilities(scenario),

    assessPQCHandshakeCompletion(scenario),

  ];

  const findings = [

    ...requiredFindings,

    assessClassicalSelection(scenario),

  ];

  const validated = requiredFindings.every(
    finding => finding.status === "PASS"
  );

  let readiness: PQCReadinessStatus =
    "UNKNOWN";

  let deploymentMode: PQCDeploymentMode =
    "UNKNOWN";

  if (validated) {

    switch (reportedClassification) {

      case "CLASSICAL":

        readiness = "CLASSICAL_ONLY";

        deploymentMode = "CLASSICAL";

        break;

      case "HYBRID":

        readiness = "HYBRID_READY";

        deploymentMode = "HYBRID";

        break;

      case "POST_QUANTUM":

        readiness = "POST_QUANTUM_READY";

        deploymentMode = "POST_QUANTUM";

        break;

    }

  }

  return {

    selectedGroup,

    reportedClassification,

    readiness,

    deploymentMode,

    findings,

    limitations: [

      "Assessment uses simulated metadata only.",

      "No cryptographic operations or live TLS connections are performed.",

      "Algorithm classification does not establish implementation security.",

      "Local registry standardization metadata requires maintenance.",

      "Endpoint capability metadata does not establish actual interoperability.",

      "Handshake authentication and certificate chain readiness are assessed separately.",

    ],

  };

}
