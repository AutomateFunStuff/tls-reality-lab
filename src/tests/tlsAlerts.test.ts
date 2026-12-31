import { describe, it, expect } from "vitest";

import {
  getTLSAlerts,
  normalizeAlertName,
  findTLSAlertByCode,
  findTLSAlertByName,
  getTLSAlertsByVersion,
  isAlertApplicable,
  isNonFailureAlert,
  getTLSAlertRegistryReference,
} from "../data/tlsAlerts";


// ==========================================
// 1. Registry Integrity - 8 tests
// ==========================================

describe("TLS Alert Registry", () => {

  it("contains 25 alert definitions", () => {
    expect(getTLSAlerts()).toHaveLength(25);
  });

  it("contains unique alert codes", () => {
    const codes = getTLSAlerts().map(
      item => item.code
    );

    expect(new Set(codes).size).toBe(codes.length);
  });

  it("contains unique alert names", () => {
    const names = getTLSAlerts().map(
      item => item.name
    );

    expect(new Set(names).size).toBe(names.length);
  });

  it("contains valid alert code ranges", () => {
    expect(
      getTLSAlerts().every(
        item =>
          Number.isInteger(item.code) &&
          item.code >= 0 &&
          item.code <= 255
      )
    ).toBe(true);
  });

  it("provides descriptions for every alert", () => {
    expect(
      getTLSAlerts().every(
        item => item.description.trim().length > 0
      )
    ).toBe(true);
  });

  it("provides diagnostic limitations", () => {
    expect(
      getTLSAlerts().every(
        item =>
          item.diagnosticLimitations.trim().length > 0
      )
    ).toBe(true);
  });

  it("provides technical references", () => {
    expect(
      getTLSAlerts().every(
        item =>
          item.references.length > 0 &&
          item.references.every(
            reference =>
              reference.url.startsWith("https://")
          )
      )
    ).toBe(true);
  });

  it("provides the IANA registry reference", () => {
    expect(
      getTLSAlertRegistryReference().url
    ).toContain("iana.org");
  });

});


// ==========================================
// 2. Alert Lookup - 8 tests
// ==========================================

describe("TLS Alert Lookup", () => {

  it("finds handshake failure by code", () => {
    expect(
      findTLSAlertByCode(40)?.name
    ).toBe("handshake_failure");
  });

  it("finds unknown CA by code", () => {
    expect(
      findTLSAlertByCode(48)?.name
    ).toBe("unknown_ca");
  });

  it("finds protocol version by name", () => {
    expect(
      findTLSAlertByName("protocol_version")?.code
    ).toBe(70);
  });

  it("finds certificate required by name", () => {
    expect(
      findTLSAlertByName("certificate_required")?.code
    ).toBe(116);
  });

  it("normalizes uppercase names", () => {
    expect(
      findTLSAlertByName("UNKNOWN_CA")?.code
    ).toBe(48);
  });

  it("normalizes whitespace", () => {
    expect(
      normalizeAlertName("  Handshake Failure  ")
    ).toBe("handshake_failure");
  });

  it("normalizes hyphenated names", () => {
    expect(
      normalizeAlertName("no-application-protocol")
    ).toBe("no_application_protocol");
  });

  it("returns undefined for unknown names", () => {
    expect(
      findTLSAlertByName("not_a_tls_alert")
    ).toBeUndefined();
  });

});


// ==========================================
// 3. Version Applicability - 6 tests
// ==========================================

describe("TLS Alert Version Applicability", () => {

  it("supports handshake failure in both versions", () => {
    expect(isAlertApplicable(40, "TLS 1.2"))
      .toBe(true);

    expect(isAlertApplicable(40, "TLS 1.3"))
      .toBe(true);
  });

  it("supports certificate required in TLS 1.3", () => {
    expect(isAlertApplicable(116, "TLS 1.3"))
      .toBe(true);
  });

  it("excludes certificate required from TLS 1.2", () => {
    expect(isAlertApplicable(116, "TLS 1.2"))
      .toBe(false);
  });

  it("restricts missing extension to TLS 1.3", () => {
    expect(isAlertApplicable(109, "TLS 1.3"))
      .toBe(true);

    expect(isAlertApplicable(109, "TLS 1.2"))
      .toBe(false);
  });

  it("supports ALPN failure in both versions", () => {
    expect(isAlertApplicable(120, "TLS 1.2"))
      .toBe(true);

    expect(isAlertApplicable(120, "TLS 1.3"))
      .toBe(true);
  });

  it("returns version-filtered definitions", () => {
    for (const version of [
      "TLS 1.2",
      "TLS 1.3",
    ] as const) {

      const alerts = getTLSAlertsByVersion(version);

      expect(alerts.length).toBeGreaterThan(0);

      expect(
        alerts.every(
          item =>
            item.applicableVersions.includes(version)
        )
      ).toBe(true);

    }
  });

});


// ==========================================
// 4. Unknown and Non-Failure Alerts - 5 tests
// ==========================================

describe("TLS Alert Diagnostic Safety", () => {

  it("does not classify unknown codes", () => {
    expect(findTLSAlertByCode(255))
      .toBeUndefined();

    expect(isAlertApplicable(255, "TLS 1.3"))
      .toBeUndefined();
  });

  it("rejects invalid alert codes", () => {
    for (const code of [
      -1,
      256,
      40.5,
      NaN,
      Infinity,
    ]) {
      expect(findTLSAlertByCode(code))
        .toBeUndefined();
    }
  });

  it("recognizes orderly closure", () => {
    expect(isNonFailureAlert(0)).toBe(true);

    expect(
      findTLSAlertByCode(0)?.possibleCategories
    ).toEqual([]);
  });

  it("recognizes user cancellation", () => {
    expect(isNonFailureAlert(90)).toBe(true);

    expect(
      findTLSAlertByCode(90)?.possibleCategories
    ).toEqual([]);
  });

  it("preserves multiple possible handshake failure causes", () => {
    expect(isNonFailureAlert(40)).toBe(false);

    expect(
      findTLSAlertByCode(40)?.possibleCategories.length
    ).toBeGreaterThan(1);
  });

});


// ==========================================
// 5. Registry Immutability - 3 tests
// ==========================================

describe("TLS Alert Registry Immutability", () => {

  it("protects the complete registry from mutation", () => {
    const alerts = getTLSAlerts();

    alerts[0].name = "modified";

    expect(getTLSAlerts()[0].name)
      .toBe("close_notify");
  });

  it("protects individual definitions from mutation", () => {
    const alert = findTLSAlertByCode(40)!;

    alert.possibleCategories.length = 0;

    expect(
      findTLSAlertByCode(40)?.possibleCategories.length
    ).toBeGreaterThan(0);
  });

  it("protects nested reference metadata", () => {
    const alert = findTLSAlertByName("unknown_ca")!;

    alert.references[0].url = "modified";

    expect(
      findTLSAlertByName("unknown_ca")
        ?.references[0].url
    ).toMatch(/^https:\/\//);
  });

});
