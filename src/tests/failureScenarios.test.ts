import { describe, it, expect } from "vitest";

import {
  getFailureScenarios,
  getFailureScenario,
  getDefaultFailureScenario,
  DEFAULT_FAILURE_SCENARIO_ID,
} from "../data/failureScenarios";

import {
  findTLSAlertByCode,
} from "../data/tlsAlerts";

import {
  tls13Handshake,
} from "../data/tls13Handshake";

import {
  tls13MutualHandshake,
} from "../data/tls13MutualHandshake";


// ==========================================
// 1. Registry Integrity - 10 tests
// ==========================================

describe("Failure Scenario Registry", () => {

  it("contains twelve failure scenarios", () => {
    expect(getFailureScenarios()).toHaveLength(12);
  });

  it("contains unique scenario IDs", () => {
    const ids = getFailureScenarios().map(
      item => item.id
    );

    expect(new Set(ids).size).toBe(ids.length);
  });

  it("contains unique titles", () => {
    const titles = getFailureScenarios().map(
      item => item.title
    );

    expect(new Set(titles).size)
      .toBe(titles.length);
  });

  it("uses simulated metadata exclusively", () => {
    expect(
      getFailureScenarios().every(
        item => item.source === "SIMULATED"
      )
    ).toBe(true);
  });

  it("provides scenario descriptions", () => {
    expect(
      getFailureScenarios().every(
        item => item.description.trim().length > 0
      )
    ).toBe(true);
  });

  it("retrieves the default scenario", () => {
    expect(getDefaultFailureScenario().id)
      .toBe(DEFAULT_FAILURE_SCENARIO_ID);
  });

  it("uses cipher mismatch as the default", () => {
    expect(DEFAULT_FAILURE_SCENARIO_ID)
      .toBe("failure-cipher-suite");
  });

  it("returns undefined for unknown IDs", () => {
    expect(getFailureScenario("unknown"))
      .toBeUndefined();
  });

  it("provides endpoint capabilities", () => {
    for (const scenario of getFailureScenarios()) {
      expect(scenario.clientCapabilities)
        .toBeDefined();

      expect(scenario.serverCapabilities)
        .toBeDefined();
    }
  });

  it("provides a reported failure stage", () => {
    expect(
      getFailureScenarios().every(
        item => item.reportedFailureStage !== "UNKNOWN"
      )
    ).toBe(true);
  });

});


// ==========================================
// 2. Timeline Integrity - 8 tests
// ==========================================

describe("Failure Handshake Timelines", () => {

  it("starts each timeline with ClientHello", () => {
    for (const scenario of getFailureScenarios()) {
      expect(scenario.messages[0].name)
        .toBe("ClientHello");
    }
  });

  it("ends each timeline with an Alert", () => {
    for (const scenario of getFailureScenarios()) {
      expect(scenario.messages.at(-1)?.name)
        .toBe("Alert");
    }
  });

  it("uses sequential message IDs", () => {
    for (const scenario of getFailureScenarios()) {
      expect(
        scenario.messages.map(item => item.id)
      ).toEqual(
        scenario.messages.map((_, i) => i + 1)
      );
    }
  });

  it("uses distinct senders and receivers", () => {
    for (const scenario of getFailureScenarios()) {
      expect(
        scenario.messages.every(
          item => item.sender !== item.receiver
        )
      ).toBe(true);
    }
  });

  it("contains exactly one alert per scenario", () => {
    for (const scenario of getFailureScenarios()) {
      expect(
        scenario.messages.filter(
          item => item.name === "Alert"
        )
      ).toHaveLength(1);
    }
  });

  it("does not report client Finished completion", () => {
    for (const scenario of getFailureScenarios()) {
      expect(
        scenario.messages.some(
          item =>
            item.name === "Finished" &&
            item.sender === "CLIENT"
        )
      ).toBe(false);
    }
  });

  it("includes technical references", () => {
    for (const scenario of getFailureScenarios()) {
      expect(
        scenario.messages.every(
          item => item.rfcReference.length > 0
        )
      ).toBe(true);
    }
  });

  it("contains descriptive fields", () => {
    for (const scenario of getFailureScenarios()) {
      expect(
        scenario.messages.every(
          item => item.fields.length > 0
        )
      ).toBe(true);
    }
  });

});


// ==========================================
// 3. Alert Consistency - 6 tests
// ==========================================

describe("Failure Alert Metadata", () => {

  it("provides a fatal alert for each scenario", () => {
    for (const scenario of getFailureScenarios()) {
      expect(scenario.alert?.level)
        .toBe("FATAL");
    }
  });

  it("uses registered TLS alert codes", () => {
    for (const scenario of getFailureScenarios()) {
      expect(
        findTLSAlertByCode(scenario.alert!.code!)
      ).toBeDefined();
    }
  });

  it("matches alert names with registered codes", () => {
    for (const scenario of getFailureScenarios()) {
      expect(scenario.alert?.description).toBe(
        findTLSAlertByCode(
          scenario.alert!.code!
        )?.name
      );
    }
  });

  it("matches timeline alert senders", () => {
    for (const scenario of getFailureScenarios()) {
      expect(scenario.messages.at(-1)?.sender)
        .toBe(scenario.alert?.sender);
    }
  });

  it("matches timeline alert receivers", () => {
    for (const scenario of getFailureScenarios()) {
      expect(scenario.messages.at(-1)?.receiver)
        .toBe(scenario.alert?.receiver);
    }
  });

  it("matches timeline alert visibility", () => {
    for (const scenario of getFailureScenarios()) {
      expect(scenario.messages.at(-1)?.protection)
        .toBe(scenario.alert?.visibility);
    }
  });

});


// ==========================================
// 4. Individual Failure Conditions - 12 tests
// ==========================================

describe("Individual Failure Scenarios", () => {

  it("models incompatible TLS versions", () => {
    const scenario = getFailureScenario(
      "failure-protocol-version"
    )!;

    expect(
      scenario.clientCapabilities.supportedVersions
    ).toEqual(["TLS 1.3"]);

    expect(
      scenario.serverCapabilities.supportedVersions
    ).toEqual(["TLS 1.2"]);

    expect(scenario.alert?.code).toBe(70);
  });

  it("models incompatible cipher suites", () => {
    const scenario = getFailureScenario(
      "failure-cipher-suite"
    )!;

    const client =
      scenario.clientCapabilities.cipherSuites!;

    const server =
      scenario.serverCapabilities.cipherSuites!;

    expect(
      client.filter(value => server.includes(value))
    ).toEqual([]);
  });

  it("models incompatible key exchange groups", () => {
    const scenario = getFailureScenario(
      "failure-key-exchange-group"
    )!;

    const client =
      scenario.clientCapabilities.supportedGroups!;

    const server =
      scenario.serverCapabilities.supportedGroups!;

    expect(
      client.filter(value => server.includes(value))
    ).toEqual([]);
  });

  it("models inconsistent server key share selection", () => {
    const scenario = getFailureScenario(
      "failure-key-share"
    )!;

    expect(scenario.negotiation.selectedGroup)
      .toBe("secp256r1");

    expect(scenario.negotiation.clientKeyShareGroups)
      .not.toContain("secp256r1");

    expect(scenario.negotiation.helloRetryCount)
      .toBe(0);

    expect(scenario.alert?.sender)
      .toBe("CLIENT");
  });

  it("models incompatible signature algorithms", () => {
    const scenario = getFailureScenario(
      "failure-signature-algorithm"
    )!;

    const client =
      scenario.clientCapabilities.signatureAlgorithms!;

    const server =
      scenario.serverCapabilities.signatureAlgorithms!;

    expect(
      client.filter(value => server.includes(value))
    ).toEqual([]);
  });

  it("models an expired server certificate", () => {
    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    expect(scenario.serverCertificate.validity)
      .toBe("EXPIRED");

    expect(scenario.alert?.code).toBe(45);

    expect(scenario.alert?.sender).toBe("CLIENT");
  });

  it("models an untrusted server certificate", () => {
    const scenario = getFailureScenario(
      "failure-untrusted-server-certificate"
    )!;

    expect(scenario.serverCertificate.trust)
      .toBe("UNTRUSTED");

    expect(scenario.alert?.code).toBe(48);

    expect(scenario.alert?.sender).toBe("CLIENT");
  });

  it("models a missing required client certificate", () => {
    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    expect(scenario.clientAuthenticationPolicy)
      .toBe("REQUIRED");

    expect(scenario.clientCertificate.presence)
      .toBe("ABSENT");

    expect(scenario.alert?.code).toBe(116);

    expect(scenario.alert?.sender).toBe("SERVER");
  });

  it("models an untrusted client certificate", () => {
    const scenario = getFailureScenario(
      "failure-untrusted-client-certificate"
    )!;

    expect(scenario.clientCertificate.trust)
      .toBe("UNTRUSTED");

    expect(scenario.alert?.code).toBe(48);

    expect(scenario.alert?.sender).toBe("SERVER");
  });

  it("models incompatible ALPN capabilities", () => {
    const scenario = getFailureScenario(
      "failure-alpn"
    )!;

    expect(
      scenario.clientCapabilities.applicationProtocols
    ).toEqual(["h2"]);

    expect(
      scenario.serverCapabilities.applicationProtocols
    ).toEqual(["http/1.1"]);

    expect(scenario.alert?.code).toBe(120);
  });

  it("models certificate identity mismatch", () => {
    const scenario = getFailureScenario(
      "failure-hostname-mismatch"
    )!;

    expect(scenario.serverCertificate.identity)
      .toBe("MISMATCH");

    expect(scenario.alert?.sender)
      .toBe("CLIENT");
  });

  it("models an unexpected handshake message", () => {
    const scenario = getFailureScenario(
      "failure-unexpected-message"
    )!;

    expect(
      scenario.messages.some(
        item => item.name === "ServerHelloDone"
      )
    ).toBe(true);

    expect(scenario.alert?.code).toBe(10);
  });

});


// ==========================================
// 5. Registry Isolation - 4 tests
// ==========================================

describe("Failure Scenario Isolation", () => {

  it("protects the scenario registry from mutation", () => {
    const scenarios = getFailureScenarios();

    scenarios.length = 0;

    expect(getFailureScenarios()).toHaveLength(12);
  });

  it("protects nested capability metadata", () => {
    const scenario = getDefaultFailureScenario();

    scenario.clientCapabilities.cipherSuites!
      .push("modified");

    expect(
      getDefaultFailureScenario()
        .clientCapabilities.cipherSuites
    ).not.toContain("modified");
  });

  it("protects timeline metadata from mutation", () => {
    const scenario = getDefaultFailureScenario();

    scenario.messages[0].name = "modified";

    expect(
      getDefaultFailureScenario().messages[0].name
    ).toBe("ClientHello");
  });

  it("preserves the original successful handshakes", () => {
    expect(tls13Handshake.messages).toHaveLength(7);

    expect(tls13MutualHandshake.messages)
      .toHaveLength(10);

    expect(
      tls13Handshake.messages.some(
        item => item.name === "Alert"
      )
    ).toBe(false);

    expect(
      tls13MutualHandshake.messages.some(
        item => item.name === "Alert"
      )
    ).toBe(false);
  });

});
