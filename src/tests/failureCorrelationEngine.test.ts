import { describe, it, expect } from "vitest";

import {
  assessUnexpectedMessages,
  assessHandshakeOrdering,
  assessRetrySequence,
  assessFailureSequence,
  correlateTLSAlert,
  correlateFailureFindings,
} from "../services/failureCorrelationEngine";

import {
  assessCapabilityFailures,
} from "../services/failureCapabilityEngine";

import {
  assessCertificateFailures,
} from "../services/failureCertificateEngine";

import {
  getFailureScenario,
  getDefaultFailureScenario,
} from "../data/failureScenarios";

import type {
  FailureScenario,
} from "../types/failureIntelligence";


function getCause(scenario: FailureScenario) {

  const findings = [

    ...assessCapabilityFailures(scenario),

    ...assessCertificateFailures(scenario),

  ];

  if (!findings[0]) {
    throw new Error("Missing test root cause");
  }

  return findings[0];

}


// ==========================================
// 1. Unexpected Messages - 5 tests
// ==========================================

describe("Unexpected Handshake Messages", () => {

  it("detects unexpected ServerHelloDone", () => {

    const scenario = getFailureScenario(
      "failure-unexpected-message"
    )!;

    expect(
      assessUnexpectedMessages(scenario)
    ).toHaveLength(1);

  });

  it("preserves uncertainty before version selection", () => {

    const scenario = getFailureScenario(
      "failure-unexpected-message"
    )!;

    expect(
      assessUnexpectedMessages(scenario)[0].status
    ).toBe("POSSIBLE");

  });

  it("supports finding when TLS 1.3 is selected", () => {

    const scenario = getFailureScenario(
      "failure-unexpected-message"
    )!;

    scenario.negotiation.selectedVersion =
      "TLS 1.3";

    expect(
      assessUnexpectedMessages(scenario)[0].status
    ).toBe("SUPPORTED_BY_METADATA");

  });

  it("does not apply TLS 1.3 rules to selected TLS 1.2", () => {

    const scenario = getFailureScenario(
      "failure-unexpected-message"
    )!;

    scenario.negotiation.selectedVersion =
      "TLS 1.2";

    expect(
      assessUnexpectedMessages(scenario)
    ).toEqual([]);

  });

  it("does not flag normal cipher failure timeline", () => {

    expect(
      assessUnexpectedMessages(
        getDefaultFailureScenario()
      )
    ).toEqual([]);

  });

});


// ==========================================
// 2. Message Ordering - 5 tests
// ==========================================

describe("Failure Handshake Ordering", () => {

  it("accepts normal failure ordering", () => {

    expect(
      assessHandshakeOrdering(
        getDefaultFailureScenario()
      )
    ).toEqual([]);

  });

  it("detects messages after fatal alert", () => {

    const scenario = getDefaultFailureScenario();

    scenario.messages.push(
      structuredClone(scenario.messages[0])
    );

    expect(
      assessHandshakeOrdering(scenario)
        .map(item => item.id)
    ).toContain("messages-after-fatal-alert");

  });

  it("does not treat warning as fatal", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert!.level = "WARNING";

    scenario.messages.push(
      structuredClone(scenario.messages[0])
    );

    expect(
      assessHandshakeOrdering(scenario)
    ).toEqual([]);

  });

  it("detects reversed Hello ordering", () => {

    const scenario = getFailureScenario(
      "failure-key-share"
    )!;

    const [client, server, alert] =
      scenario.messages;

    scenario.messages = [
      server, client, alert,
    ];

    expect(
      assessHandshakeOrdering(scenario)
        .map(item => item.id)
    ).toContain(
      "server-hello-before-client-hello"
    );

  });

  it("handles empty timelines", () => {

    const scenario = getDefaultFailureScenario();

    scenario.messages = [];

    expect(
      assessHandshakeOrdering(scenario)
    ).toEqual([]);

  });

});


// ==========================================
// 3. Retry Consistency - 4 tests
// ==========================================

describe("HelloRetryRequest Failure Sequence", () => {

  it("accepts zero retries", () => {

    expect(
      assessRetrySequence(
        getDefaultFailureScenario()
      )
    ).toEqual([]);

  });

  it("detects retry count inconsistency", () => {

    const scenario = getDefaultFailureScenario();

    scenario.negotiation.helloRetryCount = 1;

    expect(
      assessRetrySequence(scenario)[0].id
    ).toBe(
      "hello-retry-count-inconsistency"
    );

  });

  it("preserves unknown retry count", () => {

    const scenario = getDefaultFailureScenario();

    scenario.negotiation.helloRetryCount = null;

    expect(
      assessRetrySequence(scenario)
    ).toEqual([]);

  });

  it("detects multiple retry requests", () => {

    const scenario = getDefaultFailureScenario();

    const retry = {
      ...structuredClone(scenario.messages[0]),
      name: "HelloRetryRequest",
      sender: "SERVER" as const,
      receiver: "CLIENT" as const,
    };

    scenario.messages.splice(
      1,
      0,
      retry,
      structuredClone(retry)
    );

    scenario.negotiation.helloRetryCount = 2;

    expect(
      assessRetrySequence(scenario)
        .map(item => item.id)
    ).toContain(
      "multiple-hello-retry-requests"
    );

  });

});


// ==========================================
// 4. Alert Correlation - 12 tests
// ==========================================

describe("TLS Alert Correlation", () => {

  it("correlates cipher mismatch", () => {

    const scenario = getDefaultFailureScenario();

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("CONSISTENT");

  });

  it("correlates protocol mismatch", () => {

    const scenario = getFailureScenario(
      "failure-protocol-version"
    )!;

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("CONSISTENT");

  });

  it("correlates expired certificate", () => {

    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("CONSISTENT");

  });

  it("correlates missing client certificate", () => {

    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("CONSISTENT");

  });

  it("preserves missing alert uncertainty", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert = null;

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("INCONCLUSIVE");

  });

  it("preserves unknown alert uncertainty", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert!.code = 255;

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("INCONCLUSIVE");

  });

  it("detects alert name and code conflict", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert!.description = "unknown_ca";

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("CONFLICTING");

  });

  it("does not infer failure from orderly closure", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert!.code = 0;

    scenario.alert!.description = "close_notify";

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("NOT_APPLICABLE");

  });

  it("detects certificate alert sender conflict", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-server-certificate"
    )!;

    scenario.alert!.sender = "SERVER";

    scenario.alert!.receiver = "CLIENT";

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("CONFLICTING");

  });

  it("detects identical alert sender and receiver", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert!.receiver =
      scenario.alert!.sender;

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("CONFLICTING");

  });

  it("does not elevate insufficient evidence", () => {

    const scenario = getDefaultFailureScenario();

    scenario.clientCapabilities.cipherSuites =
      null;

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("INCONCLUSIVE");

  });

  it("preserves uncertainty for unrelated alerts", () => {

    const scenario = getDefaultFailureScenario();

    scenario.alert!.code = 80;

    scenario.alert!.description = "internal_error";

    expect(
      correlateTLSAlert(
        scenario,
        getCause(scenario)
      ).status
    ).toBe("INCONCLUSIVE");

  });

});


// ==========================================
// 5. Consolidated Assessment - 4 tests
// ==========================================

describe("Consolidated Failure Correlation", () => {

  it("combines sequence findings", () => {

    const scenario = getFailureScenario(
      "failure-unexpected-message"
    )!;

    expect(
      assessFailureSequence(scenario)
    ).toHaveLength(1);

  });

  it("correlates multiple findings independently", () => {

    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    scenario.serverCertificate.trust =
      "UNTRUSTED";

    const findings =
      assessCertificateFailures(scenario);

    const results =
      correlateFailureFindings(
        scenario,
        findings
      );

    expect(
      results.map(item => item.status)
    ).toEqual([
      "CONSISTENT",
      "INCONCLUSIVE",
    ]);

  });

  it("handles empty finding collections", () => {

    expect(
      correlateFailureFindings(
        getDefaultFailureScenario(),
        []
      )
    ).toEqual([]);

  });

  it("does not mutate scenarios or findings", () => {

    const scenario = getDefaultFailureScenario();

    const findings =
      assessCapabilityFailures(scenario);

    const originalScenario =
      structuredClone(scenario);

    const originalFindings =
      structuredClone(findings);

    assessFailureSequence(scenario);

    correlateFailureFindings(
      scenario,
      findings
    );

    expect(scenario).toEqual(originalScenario);

    expect(findings).toEqual(originalFindings);

  });

});
