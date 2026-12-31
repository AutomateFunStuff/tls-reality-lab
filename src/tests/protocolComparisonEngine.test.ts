import { describe, expect, it } from "vitest";

import {
  DEFAULT_NETWORK_RTT_MS,
  getCertificateVisibility,
  calculatePercentage,
  determineComparisonStatus,
  createComparisonScenario,
  compareHandshakes,
} from "../services/protocolComparisonEngine";

import {
  tls13Handshake,
} from "../data/tls13Handshake";

import {
  tls12Handshake,
} from "../data/tls12Handshake";

import {
  tls13MutualHandshake,
} from "../data/tls13MutualHandshake";

import {
  tls12MutualHandshake,
} from "../data/tls12MutualHandshake";

import {
  tls13HelloRetryHandshake,
} from "../data/tls13HelloRetryHandshake";


// ==========================================
// 1. Certificate Visibility — 6 tests
// ==========================================

describe("Certificate visibility", () => {

  it("identifies TLS 1.3 server certificate encryption", () => {
    expect(
      getCertificateVisibility(tls13Handshake, "SERVER")
    ).toBe("ENCRYPTED");
  });

  it("identifies TLS 1.2 server certificate visibility", () => {
    expect(
      getCertificateVisibility(tls12Handshake, "SERVER")
    ).toBe("PLAINTEXT");
  });

  it("identifies TLS 1.3 client certificate encryption", () => {
    expect(
      getCertificateVisibility(tls13MutualHandshake, "CLIENT")
    ).toBe("ENCRYPTED");
  });

  it("identifies TLS 1.2 client certificate visibility", () => {
    expect(
      getCertificateVisibility(tls12MutualHandshake, "CLIENT")
    ).toBe("PLAINTEXT");
  });

  it("identifies when client authentication is not requested", () => {
    expect(
      getCertificateVisibility(tls13Handshake, "CLIENT")
    ).toBe("NOT_REQUESTED");
  });

  it("handles a missing requested client certificate", () => {

    const scenario =
      structuredClone(tls13MutualHandshake);

    scenario.messages = scenario.messages.filter(
      message =>
        !(
          message.name === "Certificate" &&
          message.sender === "CLIENT"
        )
    );

    expect(
      getCertificateVisibility(scenario, "CLIENT")
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// 2. Percentage Calculations — 6 tests
// ==========================================

describe("Percentage calculations", () => {

  it("calculates TLS 1.3 encrypted percentage", () => {
    expect(calculatePercentage(5, 7))
      .toBe(71.43);
  });

  it("calculates TLS 1.2 encrypted percentage", () => {
    expect(calculatePercentage(2, 10))
      .toBe(20);
  });

  it("handles fully encrypted sequences", () => {
    expect(calculatePercentage(10, 10))
      .toBe(100);
  });

  it("handles zero encrypted messages", () => {
    expect(calculatePercentage(0, 10))
      .toBe(0);
  });

  it("handles empty sequences", () => {
    expect(calculatePercentage(0, 0))
      .toBe(0);
  });

  it("handles invalid percentage inputs", () => {
    expect(calculatePercentage(-1, 10)).toBe(0);
    expect(calculatePercentage(11, 10)).toBe(0);
    expect(calculatePercentage(NaN, 10)).toBe(0);
    expect(calculatePercentage(1, Infinity)).toBe(0);
    expect(calculatePercentage(1, -10)).toBe(0);
  });

});


// ==========================================
// 3. Comparison Status — 5 tests
// ==========================================

describe("Comparison status", () => {

  it("identifies matching parameters", () => {
    expect(
      determineComparisonStatus(
        "AES-128-GCM",
        "AES-128-GCM"
      )
    ).toBe("SAME");
  });

  it("identifies different parameters", () => {
    expect(
      determineComparisonStatus("TLS 1.2", "TLS 1.3")
    ).toBe("DIFFERENT");
  });

  it("identifies unknown parameters", () => {
    expect(
      determineComparisonStatus("Unknown", "X25519")
    ).toBe("UNKNOWN");

    expect(
      determineComparisonStatus("X25519", "UNKNOWN")
    ).toBe("UNKNOWN");

    expect(
      determineComparisonStatus("Unknown", "Unknown")
    ).toBe("UNKNOWN");
  });

  it("handles empty parameter values", () => {
    expect(
      determineComparisonStatus("", "X25519")
    ).toBe("UNKNOWN");

    expect(
      determineComparisonStatus("X25519", " ")
    ).toBe("UNKNOWN");
  });

  it("normalizes surrounding whitespace", () => {
    expect(
      determineComparisonStatus(" X25519 ", "X25519")
    ).toBe("SAME");
  });

});


// ==========================================
// 4. Scenario Metadata — 5 tests
// ==========================================

describe("Comparison scenario metadata", () => {

  it("preserves scenario identity", () => {

    const result =
      createComparisonScenario(tls13Handshake);

    expect(result.id).toBe(tls13Handshake.id);
    expect(result.title).toBe(tls13Handshake.title);
    expect(result.version).toBe("TLS 1.3");
    expect(result.source).toBe("SIMULATED");

  });

  it("includes handshake summary metadata", () => {

    const result =
      createComparisonScenario(tls13Handshake);

    expect(result.summary.protocol).toBe("TLS 1.3");

    expect(result.summary.keyExchangeGroup)
      .toBe("X25519");

    expect(result.summary.cipherSuite)
      .toBe("TLS_AES_128_GCM_SHA256");

  });

  it("calculates TLS 1.3 visibility percentages", () => {

    const result =
      createComparisonScenario(tls13Handshake);

    expect(result.plaintextPercentage).toBe(28.57);
    expect(result.encryptedPercentage).toBe(71.43);

  });

  it("calculates TLS 1.2 visibility percentages", () => {

    const result =
      createComparisonScenario(tls12Handshake);

    expect(result.plaintextPercentage).toBe(80);
    expect(result.encryptedPercentage).toBe(20);

  });

  it("includes both certificate visibility attributes", () => {

    const result =
      createComparisonScenario(tls13MutualHandshake);

    expect(result.serverCertificateVisibility)
      .toBe("ENCRYPTED");

    expect(result.clientCertificateVisibility)
      .toBe("ENCRYPTED");

  });

});


// ==========================================
// 5. TLS Protocol Comparison — 6 tests
// ==========================================

describe("TLS 1.2 versus TLS 1.3 comparison", () => {

  const result = compareHandshakes(
    tls12Handshake,
    tls13Handshake
  );

  it("preserves both comparison scenarios", () => {

    expect(result.source).toBe("SIMULATED");
    expect(result.left.version).toBe("TLS 1.2");
    expect(result.right.version).toBe("TLS 1.3");

  });

  it("generates 19 unique comparison parameters", () => {

    expect(result.parameters).toHaveLength(19);

    const ids = result.parameters.map(
      parameter => parameter.id
    );

    expect(new Set(ids).size).toBe(19);

  });

  it("identifies protocol version differences", () => {

    const parameter = result.parameters.find(
      item => item.id === "protocol"
    );

    expect(parameter?.leftValue).toBe("TLS 1.2");
    expect(parameter?.rightValue).toBe("TLS 1.3");
    expect(parameter?.status).toBe("DIFFERENT");

  });

  it("identifies matching encryption algorithms", () => {

    const parameter = result.parameters.find(
      item => item.id === "encryption"
    );

    expect(parameter?.leftValue).toBe("AES-128-GCM");
    expect(parameter?.rightValue).toBe("AES-128-GCM");
    expect(parameter?.status).toBe("SAME");

  });

  it("identifies certificate visibility differences", () => {

    const parameter = result.parameters.find(
      item => item.id === "server-certificate-visibility"
    );

    expect(parameter?.leftValue).toBe("PLAINTEXT");
    expect(parameter?.rightValue).toBe("ENCRYPTED");
    expect(parameter?.status).toBe("DIFFERENT");

  });

  it("generates consistent comparison statistics", () => {

    const statistics = result.statistics;

    expect(statistics.totalParameters).toBe(19);
    expect(statistics.sameParameters).toBe(8);
    expect(statistics.differentParameters).toBe(11);
    expect(statistics.unknownParameters).toBe(0);

    expect(
      statistics.sameParameters +
      statistics.differentParameters +
      statistics.unknownParameters
    ).toBe(statistics.totalParameters);

  });

});


// ==========================================
// 6. Mutual TLS Comparison — 4 tests
// ==========================================

describe("Mutual TLS comparison", () => {

  const result = compareHandshakes(
    tls12MutualHandshake,
    tls13MutualHandshake
  );

  it("identifies client certificate requests on both sides", () => {

    const parameter = result.parameters.find(
      item => item.id === "client-auth-requested"
    );

    expect(parameter?.leftValue).toBe("Yes");
    expect(parameter?.rightValue).toBe("Yes");
    expect(parameter?.status).toBe("SAME");

  });

  it("identifies different client certificate algorithms", () => {

    const parameter = result.parameters.find(
      item => item.id === "client-certificate"
    );

    expect(parameter?.leftValue).toBe("ECDSA P-256");
    expect(parameter?.rightValue).toBe("RSA 2048");
    expect(parameter?.status).toBe("DIFFERENT");

  });

  it("identifies client certificate visibility differences", () => {

    const parameter = result.parameters.find(
      item => item.id === "client-certificate-visibility"
    );

    expect(parameter?.leftValue).toBe("PLAINTEXT");
    expect(parameter?.rightValue).toBe("ENCRYPTED");
    expect(parameter?.status).toBe("DIFFERENT");

  });

  it("calculates mutual TLS message count differences", () => {

    expect(result.left.summary.totalMessages).toBe(13);
    expect(result.right.summary.totalMessages).toBe(10);

    expect(result.performance.messageCountDifference)
      .toBe(-3);

    expect(result.left.encryptedPercentage)
      .toBe(15.38);

    expect(result.right.encryptedPercentage)
      .toBe(80);

  });

});


// ==========================================
// 7. Latency and HelloRetryRequest — 5 tests
// ==========================================

describe("Performance and retry intelligence", () => {

  it("uses the default network RTT", () => {

    const result = compareHandshakes(
      tls12Handshake,
      tls13Handshake
    );

    expect(DEFAULT_NETWORK_RTT_MS).toBe(50);

    expect(result.performance.networkRTTMs).toBe(50);

    expect(result.performance.leftEstimatedLatencyMs)
      .toBe(100);

    expect(result.performance.rightEstimatedLatencyMs)
      .toBe(50);

    expect(result.performance.latencyDifferenceMs)
      .toBe(-50);

  });

  it("supports configurable network latency", () => {

    const result = compareHandshakes(
      tls12Handshake,
      tls13Handshake,
      150
    );

    expect(result.performance.leftEstimatedLatencyMs)
      .toBe(300);

    expect(result.performance.rightEstimatedLatencyMs)
      .toBe(150);

    expect(result.performance.latencyDifferenceMs)
      .toBe(-150);

    expect(result.performance.roundTripDifference)
      .toBe(-1);

  });

  it("calculates additional HelloRetryRequest latency", () => {

    const result = compareHandshakes(
      tls13Handshake,
      tls13HelloRetryHandshake,
      50
    );

    expect(result.performance.leftEstimatedLatencyMs)
      .toBe(50);

    expect(result.performance.rightEstimatedLatencyMs)
      .toBe(100);

    expect(result.performance.latencyDifferenceMs)
      .toBe(50);

    expect(result.performance.roundTripDifference)
      .toBe(1);

    expect(result.performance.messageCountDifference)
      .toBe(2);

  });

  it("calculates encrypted percentage point differences", () => {

    const result = compareHandshakes(
      tls12Handshake,
      tls13Handshake
    );

    expect(
      result.performance.encryptedPercentagePointDifference
    ).toBe(51.43);

  });

  it("supports zero simulated network latency", () => {

    const result = compareHandshakes(
      tls12Handshake,
      tls13Handshake,
      0
    );

    expect(result.performance.leftEstimatedLatencyMs)
      .toBe(0);

    expect(result.performance.rightEstimatedLatencyMs)
      .toBe(0);

    expect(result.performance.latencyDifferenceMs)
      .toBe(0);

  });

});


// ==========================================
// 8. Resilience and Isolation — 3 tests
// ==========================================

describe("Comparison engine resilience", () => {

  it("rejects invalid network RTT values", () => {

    for (const value of [
      -1,
      NaN,
      Infinity,
      -Infinity,
    ]) {

      expect(() =>
        compareHandshakes(
          tls12Handshake,
          tls13Handshake,
          value
        )
      ).toThrow(RangeError);

    }

  });

  it("handles identical scenario comparisons", () => {

    const result = compareHandshakes(
      tls13Handshake,
      tls13Handshake
    );

    expect(result.statistics.sameParameters).toBe(19);
    expect(result.statistics.differentParameters).toBe(0);
    expect(result.statistics.unknownParameters).toBe(0);

    expect(result.performance.latencyDifferenceMs)
      .toBe(0);

    expect(result.performance.messageCountDifference)
      .toBe(0);

  });

  it("preserves inputs across all scenario combinations", () => {

    const scenarios = [
      tls12Handshake,
      tls13Handshake,
      tls12MutualHandshake,
      tls13MutualHandshake,
      tls13HelloRetryHandshake,
    ];

    const originals = structuredClone(scenarios);

    for (const left of scenarios) {

      for (const right of scenarios) {

        const result = compareHandshakes(left, right);

        expect(result.parameters).toHaveLength(19);

        expect(
          result.statistics.sameParameters +
          result.statistics.differentParameters +
          result.statistics.unknownParameters
        ).toBe(19);

      }

    }

    expect(scenarios).toEqual(originals);

  });

});
