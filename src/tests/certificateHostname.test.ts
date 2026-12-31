
import { describe, expect, it } from "vitest";

import {
  modernECDSAScenario,
  hostnameMismatchScenario,
  wildcardCertificateScenario,
  mtlsClientCertificateScenario,
} from "../data/certificateScenarios";

import {
  matchesDNSName,
  assessCertificateHostname,
} from "../services/certificateHostnameEngine";


// ==========================================
// DNS matching tests
// ==========================================

describe("DNS Identity Matching", () => {

  it.each([

    ["www.example.com", "www.example.com", true],

    ["WWW.EXAMPLE.COM", "www.example.com", true],

    ["www.example.com.", "www.example.com", true],

    ["api.example.com", "www.example.com", false],

    ["api.example.com", "*.example.com", true],

    ["API.EXAMPLE.COM", "*.example.com", true],

    ["example.com", "*.example.com", false],

    ["dev.api.example.com", "*.example.com", false],

    ["api.example.org", "*.example.com", false],

    ["api01.example.com", "api*.example.com", false],

    ["api.example.com", "*.*.example.com", false],

    ["example.com", "*.com", false],

    ["", "www.example.com", false],

    ["bad..example.com", "*.example.com", false],

    ["-api.example.com", "*.example.com", false],

    ["192.0.2.10", "192.0.2.10", false],

  ] as const)(

    "matches %s against %s: %s",

    (hostname, san, expected) => {

      expect(
        matchesDNSName(hostname, san)
      ).toBe(expected);

    }

  );

});


// ==========================================
// Certificate hostname assessment tests
// ==========================================

describe("Certificate Hostname Assessment", () => {

  it("matches a valid server certificate", () => {

    const result =
      assessCertificateHostname(
        modernECDSAScenario
      );

    expect(result.status).toBe("PASS");

    expect(result.matchedSAN)
      .toBe("www.example.com");

  });


  it("detects a hostname mismatch", () => {

    const result =
      assessCertificateHostname(
        hostnameMismatchScenario
      );

    expect(result.status).toBe("FAIL");

    expect(result.matchedSAN).toBeNull();

  });


  it("matches a wildcard certificate", () => {

    const result =
      assessCertificateHostname(
        wildcardCertificateScenario
      );

    expect(result.status).toBe("PASS");

    expect(result.matchedSAN)
      .toBe("*.example.com");

  });


  it("does not apply DNS checks to client certificates", () => {

    const result =
      assessCertificateHostname(
        mtlsClientCertificateScenario
      );

    expect(result.status)
      .toBe("NOT_APPLICABLE");

  });


  it("matches an alternate DNS SAN", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.expectedHostname =
      "api.example.com";

    const result =
      assessCertificateHostname(scenario);

    expect(result.status).toBe("PASS");

    expect(result.matchedSAN)
      .toBe("api.example.com");

  });


  it("does not fall back to Common Name", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.chain[0]
      .subjectAlternativeNames = [];

    expect(
      assessCertificateHostname(scenario).status
    ).toBe("FAIL");

  });


  it("handles a missing expected hostname", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.expectedHostname = null;

    expect(
      assessCertificateHostname(scenario).status
    ).toBe("UNKNOWN");

  });


  it("handles a missing leaf certificate", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.chain = [];

    expect(
      assessCertificateHostname(scenario).status
    ).toBe("UNKNOWN");

  });


  it("reports IP address matching as unsupported", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.expectedHostname = "192.0.2.10";

    expect(
      assessCertificateHostname(scenario).status
    ).toBe("UNKNOWN");

  });


  it("does not modify the input scenario", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    const original =
      structuredClone(scenario);

    assessCertificateHostname(scenario);

    expect(scenario).toEqual(original);

  });

});
