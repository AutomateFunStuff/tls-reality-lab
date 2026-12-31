
import { describe, expect, it } from "vitest";

import {
  modernECDSAScenario,
  expiredCertificateScenario,
  expiringCertificateScenario,
  SIMULATION_TIME,
} from "../data/certificateScenarios";

import {
  assessCertificateValidity,
  assessChainValidity,
} from "../services/certificateAssessmentEngine";


function createLeaf() {

  return structuredClone(
    modernECDSAScenario.chain[0]
  );

}


describe("Certificate Validity Engine", () => {

  it("identifies a valid certificate", () => {

    const result = assessCertificateValidity(
      createLeaf(),
      SIMULATION_TIME
    );

    expect(result.status).toBe("VALID");

  });


  it("calculates remaining full days", () => {

    const result = assessCertificateValidity(
      createLeaf(),
      SIMULATION_TIME
    );

    expect(result.daysRemaining).toBe(63);

  });


  it("identifies an expired certificate", () => {

    const result = assessCertificateValidity(
      expiredCertificateScenario.chain[0],
      SIMULATION_TIME
    );

    expect(result.status).toBe("EXPIRED");

  });


  it("identifies an expiring certificate", () => {

    const result = assessCertificateValidity(
      expiringCertificateScenario.chain[0],
      SIMULATION_TIME
    );

    expect(result.status).toBe("EXPIRING_SOON");

  });


  it("identifies a future certificate", () => {

    const certificate = createLeaf();

    certificate.validity.notBefore =
      "2027-01-01T00:00:00Z";

    const result = assessCertificateValidity(
      certificate,
      SIMULATION_TIME
    );

    expect(result.status).toBe("NOT_YET_VALID");

  });


  it("handles invalid start dates", () => {

    const certificate = createLeaf();

    certificate.validity.notBefore =
      "invalid-date";

    const result = assessCertificateValidity(
      certificate,
      SIMULATION_TIME
    );

    expect(result.status).toBe("UNKNOWN");

    expect(result.daysRemaining).toBeNull();

  });


  it("handles invalid expiration dates", () => {

    const certificate = createLeaf();

    certificate.validity.notAfter =
      "invalid-date";

    const result = assessCertificateValidity(
      certificate,
      SIMULATION_TIME
    );

    expect(result.status).toBe("UNKNOWN");

  });


  it("handles invalid assessment dates", () => {

    const result = assessCertificateValidity(
      createLeaf(),
      "invalid-date"
    );

    expect(result.status).toBe("UNKNOWN");

  });


  it("rejects reversed validity periods", () => {

    const certificate = createLeaf();

    certificate.validity.notBefore =
      "2028-01-01T00:00:00Z";

    const result = assessCertificateValidity(
      certificate,
      SIMULATION_TIME
    );

    expect(result.status).toBe("UNKNOWN");

  });


  it("supports custom expiration warnings", () => {

    const result = assessCertificateValidity(
      createLeaf(),
      SIMULATION_TIME,
      90
    );

    expect(result.status).toBe("EXPIRING_SOON");

  });


  it("rejects negative warning thresholds", () => {

    expect(() =>
      assessCertificateValidity(
        createLeaf(),
        SIMULATION_TIME,
        -1
      )
    ).toThrow(RangeError);

  });


  it("rejects non-finite warning thresholds", () => {

    expect(() =>
      assessCertificateValidity(
        createLeaf(),
        SIMULATION_TIME,
        Number.NaN
      )
    ).toThrow(RangeError);

  });


  it("handles the exact expiration boundary", () => {

    const certificate = createLeaf();

    const result = assessCertificateValidity(
      certificate,
      certificate.validity.notAfter
    );

    expect(result.status).toBe("EXPIRING_SOON");

    expect(result.daysRemaining).toBe(0);

  });


  it("detects expiration immediately after the boundary", () => {

    const certificate = createLeaf();

    const result = assessCertificateValidity(
      certificate,
      "2027-03-01T00:00:00.001Z"
    );

    expect(result.status).toBe("EXPIRED");

  });


  it("assesses every certificate in the chain", () => {

    const results = assessChainValidity(
      modernECDSAScenario
    );

    expect(results).toHaveLength(3);

    expect(
      results.every(
        result => result.status === "VALID"
      )
    ).toBe(true);

  });


  it("detects an expired intermediate CA", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.chain[1].validity.notAfter =
      "2026-12-01T00:00:00Z";

    const results =
      assessChainValidity(scenario);

    expect(results[0].status).toBe("VALID");

    expect(results[1].status).toBe("EXPIRED");

    expect(results[2].status).toBe("VALID");

  });


  it("does not modify certificate metadata", () => {

    const certificate = createLeaf();

    const original =
      structuredClone(certificate);

    assessCertificateValidity(
      certificate,
      SIMULATION_TIME
    );

    expect(certificate).toEqual(original);

  });


  it("handles an empty certificate chain", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.chain = [];

    expect(
      assessChainValidity(scenario)
    ).toEqual([]);

  });

});
