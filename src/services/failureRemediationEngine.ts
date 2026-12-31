import type {
  FailureAssessmentResult,
  FailureRootCause,
  FailureRemediation,
  RemediationTarget,
  RemediationPriority,
} from "../types/failureIntelligence";

import type {
  FailureScenario,
} from "../types/failureIntelligence";

import {
  assessFailure,
} from "./failureAssessmentEngine";


// ==========================================
// 1. Remediation Rule Model
// ==========================================

interface RemediationRule {

  title: string;

  target: RemediationTarget;

  priority: RemediationPriority;

  description: string;

  validationSteps: string[];

  securityConsiderations: string[];

}


// ==========================================
// 2. Remediation Knowledge Base
// ==========================================

const rules: Record<string, RemediationRule> = {

  "protocol-version-mismatch": {

    title: "Align supported TLS versions",

    target: "BOTH",

    priority: "HIGH",

    description:
      "Review the effective TLS version policies on both endpoints and establish a mutually supported modern protocol version.",

    validationSteps: [
      "Inspect client minimum and maximum TLS versions.",
      "Inspect server minimum and maximum TLS versions.",
      "Verify that both endpoints support TLS 1.2 or TLS 1.3.",
      "Repeat the connection test using the approved protocol policy.",
    ],

    securityConsiderations: [
      "Prefer TLS 1.3 where supported.",
      "Do not enable SSL or deprecated TLS versions.",
      "Preserve organizational minimum security requirements.",
    ],

  },

  "cipher-suite-mismatch": {

    title: "Establish a secure common cipher suite",

    target: "BOTH",

    priority: "HIGH",

    description:
      "Compare effective cipher suite policies for the applicable TLS version and configure an approved common cipher suite.",

    validationSteps: [
      "Identify the applicable TLS version.",
      "Inspect the client's offered cipher suites.",
      "Inspect the server's enabled cipher suites.",
      "Identify an approved common cipher suite.",
      "Repeat negotiation and verify the selected cipher suite.",
    ],

    securityConsiderations: [
      "Prefer approved AEAD cipher suites.",
      "Do not enable deprecated or insecure cipher suites.",
      "Do not lower security policy merely to establish connectivity.",
    ],

  },

  "key-exchange-group-mismatch": {

    title: "Align supported key exchange groups",

    target: "BOTH",

    priority: "HIGH",

    description:
      "Review supported group policies and establish a mutually supported group that satisfies organizational security requirements.",

    validationSteps: [
      "Inspect the client's supported groups.",
      "Inspect the server's enabled groups.",
      "Identify mutually supported approved groups.",
      "Verify group negotiation after the configuration change.",
    ],

    securityConsiderations: [
      "Use approved modern key exchange groups.",
      "Preserve forward secrecy requirements.",
      "Do not disable required post-quantum policies without authorization.",
    ],

  },

  "key-share-inconsistency": {

    title: "Validate TLS 1.3 group selection",

    target: "BOTH",

    priority: "HIGH",

    description:
      "Investigate inconsistencies between offered groups, reported key share groups, server selection and HelloRetryRequest behavior.",

    validationSteps: [
      "Compare the client's supported group metadata.",
      "Compare the client's reported key share group metadata.",
      "Verify the server's selected group.",
      "Check whether HelloRetryRequest was required and correctly processed.",
      "Verify TLS library and intermediary compatibility.",
    ],

    securityConsiderations: [
      "Do not bypass TLS protocol validation.",
      "Use supported and patched TLS implementations.",
      "Do not weaken group security requirements.",
    ],

  },

  "signature-algorithm-mismatch": {

    title: "Align supported signature algorithms",

    target: "BOTH",

    priority: "HIGH",

    description:
      "Review handshake signature capabilities and certificate public key compatibility for the applicable TLS version.",

    validationSteps: [
      "Inspect client signature algorithm capabilities.",
      "Inspect server signature algorithm capabilities.",
      "Verify certificate public key algorithm compatibility.",
      "Identify an approved common signature scheme.",
      "Repeat the handshake and verify authentication.",
    ],

    securityConsiderations: [
      "Do not enable deprecated signature algorithms.",
      "Apply TLS version-specific signature requirements.",
      "Preserve certificate authentication validation.",
    ],

  },

  "server-certificate-expired": {

    title: "Renew the expired server certificate",

    target: "SERVER",

    priority: "IMMEDIATE",

    description:
      "Verify certificate validity and deploy a renewed certificate issued by an approved certificate authority.",

    validationSteps: [
      "Verify the certificate validity dates.",
      "Verify the validating endpoint's clock.",
      "Obtain a renewed certificate through the approved CA.",
      "Deploy the renewed certificate and required intermediate chain.",
      "Verify certificate validity and successful authentication.",
    ],

    securityConsiderations: [
      "Never disable certificate expiration validation.",
      "Preserve approved certificate issuance policies.",
      "Validate the replacement certificate before deployment.",
    ],

  },

  "client-certificate-expired": {

    title: "Renew the expired client certificate",

    target: "CLIENT",

    priority: "IMMEDIATE",

    description:
      "Renew the client authentication certificate through the approved certificate authority.",

    validationSteps: [
      "Verify client certificate validity dates.",
      "Verify the server's clock.",
      "Obtain an approved replacement certificate.",
      "Configure the application to use the replacement.",
      "Repeat mutual TLS authentication.",
    ],

    securityConsiderations: [
      "Preserve mandatory client authentication.",
      "Do not bypass certificate validity checks.",
      "Maintain approved client identity policies.",
    ],

  },

  "server-certificate-not-yet-valid": {

    title: "Validate server certificate activation",

    target: "BOTH",

    priority: "HIGH",

    description:
      "Determine whether the certificate validity period has started and whether endpoint clocks are accurate.",

    validationSteps: [
      "Inspect the certificate Not Before timestamp.",
      "Verify client and server time synchronization.",
      "Confirm the intended certificate activation date.",
      "Deploy a currently valid approved certificate if necessary.",
    ],

    securityConsiderations: [
      "Do not bypass validity checks.",
      "Do not manipulate system time to accept invalid certificates.",
    ],

  },

  "client-certificate-not-yet-valid": {

    title: "Validate client certificate activation",

    target: "BOTH",

    priority: "HIGH",

    description:
      "Verify the client certificate activation date and the validating server's clock.",

    validationSteps: [
      "Inspect the client certificate Not Before timestamp.",
      "Verify endpoint time synchronization.",
      "Confirm certificate deployment timing.",
      "Repeat authentication using a currently valid certificate.",
    ],

    securityConsiderations: [
      "Preserve certificate validity enforcement.",
      "Preserve mutual TLS authentication requirements.",
    ],

  },

  "server-certificate-untrusted": {

    title: "Validate server certificate trust",

    target: "BOTH",

    priority: "HIGH",

    description:
      "Inspect the server certificate chain and the client's approved trust configuration to determine why trust validation failed.",

    validationSteps: [
      "Inspect the server certificate issuer.",
      "Verify the required intermediate certificates.",
      "Verify the client's approved trust anchors.",
      "Validate the certificate path and applicable policies.",
      "Repeat authentication with trust validation enabled.",
    ],

    securityConsiderations: [
      "Do not disable certificate verification.",
      "Do not blindly trust an unknown certificate authority.",
      "Verify trust anchors through an authorized source.",
    ],

  },

  "client-certificate-untrusted": {

    title: "Validate client certificate trust",

    target: "BOTH",

    priority: "HIGH",

    description:
      "Inspect the client certificate chain and server trust configuration used for mutual TLS authentication.",

    validationSteps: [
      "Inspect the client certificate issuer.",
      "Verify the required intermediate certificates.",
      "Inspect the server's approved client CA configuration.",
      "Verify client authentication certificate usage.",
      "Repeat mutual TLS authentication.",
    ],

    securityConsiderations: [
      "Preserve mandatory client certificate validation.",
      "Do not trust unauthorized certificate authorities.",
      "Preserve application identity and authorization policies.",
    ],

  },

  "required-client-certificate-missing": {

    title: "Configure required client authentication",

    target: "CLIENT",

    priority: "HIGH",

    description:
      "Configure the client application to present an approved authentication certificate that satisfies the server's mutual TLS policy.",

    validationSteps: [
      "Verify the server's client authentication requirement.",
      "Inspect the client's certificate selection configuration.",
      "Verify certificate validity and client authentication usage.",
      "Verify compatibility with the server's approved CA policy.",
      "Repeat mutual TLS authentication.",
    ],

    securityConsiderations: [
      "Do not disable mandatory mutual TLS.",
      "Do not replace required authentication with optional authentication.",
      "Use only authorized application identities.",
    ],

  },

  "alpn-mismatch": {

    title: "Align application protocol policies",

    target: "BOTH",

    priority: "HIGH",

    description:
      "Configure a mutually supported application protocol that is compatible with the application and intermediary infrastructure.",

    validationSteps: [
      "Inspect the client's ALPN offer.",
      "Inspect the server's supported ALPN identifiers.",
      "Verify application support for HTTP/2 or HTTP/1.1 as applicable.",
      "Repeat negotiation and verify the selected application protocol.",
    ],

    securityConsiderations: [
      "Do not bypass application protocol requirements.",
      "Verify protocol compatibility across intermediaries.",
    ],

  },

  "server-certificate-identity-mismatch": {

    title: "Correct server certificate identity",

    target: "SERVER",

    priority: "HIGH",

    description:
      "Verify the expected service hostname and deploy the appropriate certificate containing a matching authorized identity.",

    validationSteps: [
      "Identify the expected service hostname.",
      "Inspect the certificate Subject Alternative Name entries.",
      "Verify SNI routing and certificate selection.",
      "Deploy the correct certificate if required.",
      "Repeat hostname validation.",
    ],

    securityConsiderations: [
      "Never disable hostname verification.",
      "Do not accept an unrelated certificate identity.",
      "Preserve approved certificate naming policies.",
    ],

  },

};


// ==========================================
// 3. Investigation-Only Recommendations
// ==========================================

function createInvestigation(
  cause: FailureRootCause
): FailureRemediation {

  return {

    id: `investigate-${cause.id}`,

    rootCauseId: cause.id,

    title: `Investigate: ${cause.title}`,

    target: "BOTH",

    priority: "INFORMATIONAL",

    description:
      "The available evidence does not establish a confirmed root cause. Collect additional non-sensitive diagnostic metadata before making configuration changes.",

    validationSteps: [
      "Review the reported failure stage.",
      "Review the alert description and reporting endpoint.",
      "Compare relevant endpoint configuration metadata.",
      "Resolve contradictory or missing diagnostic evidence.",
      "Repeat the assessment before applying corrective changes.",
    ],

    securityConsiderations: [
      "Do not weaken security controls based on an unconfirmed diagnosis.",
      "Use non-sensitive diagnostic metadata only.",
      "Follow approved change management procedures.",
    ],

    references: structuredClone(cause.references),

  };

}


// ==========================================
// 4. Generate Individual Remediation
// ==========================================

export function generateRemediation(
  cause: FailureRootCause
): FailureRemediation | null {

  if (
    cause.status === "CONTRADICTED" ||
    cause.status === "INSUFFICIENT_EVIDENCE"
  ) {
    return null;
  }

  if (cause.status === "POSSIBLE") {

    return createInvestigation(cause);

  }

  const rule = Object.hasOwn(rules, cause.id)
    ? rules[cause.id]
    : undefined;

  if (!rule) {

    return createInvestigation(cause);

  }

  return {

    id: `remediate-${cause.id}`,

    rootCauseId: cause.id,

    ...structuredClone(rule),

    references: structuredClone(cause.references),

  };

}


// ==========================================
// 5. Recommendation Ranking
// ==========================================

const priorityRank: Record<
  RemediationPriority,
  number
> = {

  IMMEDIATE: 4,

  HIGH: 3,

  NORMAL: 2,

  INFORMATIONAL: 1,

};


export function rankRemediations(
  remediations: FailureRemediation[]
): FailureRemediation[] {

  return structuredClone(remediations).sort(
    (left, right) =>

      priorityRank[right.priority] -
        priorityRank[left.priority] ||

      left.id.localeCompare(right.id)

  );

}


// ==========================================
// 6. Generate Assessment Recommendations
// ==========================================

export function generateFailureRemediations(
  assessment: FailureAssessmentResult
): FailureRemediation[] {

  const recommendations = new Map<
    string,
    FailureRemediation
  >();

  for (const cause of assessment.rootCauses) {

    // Only the identified primary cause receives
    // a direct corrective recommendation.
    // Other candidates require investigation.

    const effectiveCause: FailureRootCause =

      cause.status === "SUPPORTED_BY_METADATA" &&
      (
        assessment.status !== "ROOT_CAUSE_IDENTIFIED" ||
        assessment.primaryRootCauseId !== cause.id
      )

        ? {
            ...cause,
            status: "POSSIBLE",
          }

        : cause;

    const recommendation =
      generateRemediation(effectiveCause);

    if (
      recommendation &&
      !recommendations.has(recommendation.rootCauseId)
    ) {

      recommendations.set(
        recommendation.rootCauseId,
        recommendation
      );

    }

  }

  return rankRemediations(
    [...recommendations.values()]
  );

}


// ==========================================
// 7. Enrich Failure Assessment
// ==========================================

export function enrichFailureAssessment(
  assessment: FailureAssessmentResult
): FailureAssessmentResult {

  const result = structuredClone(assessment);

  result.remediations =
    generateFailureRemediations(result);

  result.summary.totalRemediations =
    result.remediations.length;

  return result;

}


// ==========================================
// 8. Complete Failure Intelligence Workflow
// ==========================================

export function assessFailureWithRemediation(
  scenario: FailureScenario
): FailureAssessmentResult {

  return enrichFailureAssessment(
    assessFailure(scenario)
  );

}
