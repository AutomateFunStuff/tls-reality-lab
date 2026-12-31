
import { describe, expect, it } from "vitest";

import {
  modernECDSAScenario,
  mtlsClientCertificateScenario,
} from "../data/certificateScenarios";

import {
  assessKeyUsage,
  assessExtendedKeyUsage,
  assessBasicConstraints,
  assessCertificateUsage,
  assessChainUsage,
} from "../services/certificateUsageEngine";


function createLeaf() {

  return structuredClone(
    modernECDSAScenario.chain[0]
  );

}

function createIntermediate() {

  return structuredClone(
    modernECDSAScenario.chain[1]
  );

}


// ==========================================
// Key Usage tests
// ==========================================

describe("Certificate Key Usage", () => {

  it("accepts digitalSignature for a leaf", () => {

    expect(
      assessKeyUsage(createLeaf()).status
    ).toBe("PASS");

  });


  it("accepts keyCertSign for an intermediate CA", () => {

    expect(
      assessKeyUsage(createIntermediate()).status
    ).toBe("PASS");

  });


  it("accepts keyCertSign for a root CA", () => {

    expect(
      assessKeyUsage(
        modernECDSAScenario.chain[2]
      ).status
    ).toBe("PASS");

  });


  it("rejects missing digitalSignature usage", () => {

    const certificate = createLeaf();

    certificate.keyUsage = [
      "keyEncipherment",
    ];

    expect(
      assessKeyUsage(certificate).status
    ).toBe("FAIL");

  });


  it("rejects missing CA signing usage", () => {

    const certificate = createIntermediate();

    certificate.keyUsage = [
      "digitalSignature",
    ];

    expect(
      assessKeyUsage(certificate).status
    ).toBe("FAIL");

  });


  it("warns when Key Usage is unavailable", () => {

    const certificate = createLeaf();

    certificate.keyUsage = null;

    expect(
      assessKeyUsage(certificate).status
    ).toBe("WARNING");

  });


  it("rejects an empty Key Usage array", () => {

    const certificate = createLeaf();

    certificate.keyUsage = [];

    expect(
      assessKeyUsage(certificate).status
    ).toBe("FAIL");

  });


  it("rejects CA signing usage on a leaf", () => {

    const certificate = createLeaf();

    certificate.keyUsage = [
      "digitalSignature",
      "keyCertSign",
    ];

    expect(
      assessKeyUsage(certificate).status
    ).toBe("FAIL");

  });


  it("normalizes Key Usage identifiers", () => {

    const certificate = createLeaf();

    certificate.keyUsage = [
      " DIGITALSIGNATURE ",
    ];

    expect(
      assessKeyUsage(certificate).status
    ).toBe("PASS");

  });

});


// ==========================================
// Extended Key Usage tests
// ==========================================

describe("Certificate Extended Key Usage", () => {

  it("accepts serverAuth for server authentication", () => {

    expect(
      assessExtendedKeyUsage(
        createLeaf(),
        "SERVER_AUTH"
      ).status
    ).toBe("PASS");

  });


  it("accepts clientAuth for mTLS", () => {

    expect(
      assessExtendedKeyUsage(
        mtlsClientCertificateScenario.chain[0],
        "CLIENT_AUTH"
      ).status
    ).toBe("PASS");

  });


  it("rejects serverAuth-only certificate for mTLS", () => {

    expect(
      assessExtendedKeyUsage(
        createLeaf(),
        "CLIENT_AUTH"
      ).status
    ).toBe("FAIL");

  });


  it("rejects clientAuth-only certificate for server TLS", () => {

    expect(
      assessExtendedKeyUsage(
        mtlsClientCertificateScenario.chain[0],
        "SERVER_AUTH"
      ).status
    ).toBe("FAIL");

  });


  it("accepts certificates with both authentication purposes", () => {

    const certificate = createLeaf();

    certificate.extendedKeyUsage = [
      "serverAuth",
      "clientAuth",
    ];

    expect(
      assessExtendedKeyUsage(
        certificate,
        "SERVER_AUTH"
      ).status
    ).toBe("PASS");

    expect(
      assessExtendedKeyUsage(
        certificate,
        "CLIENT_AUTH"
      ).status
    ).toBe("PASS");

  });


  it("warns when EKU metadata is unavailable", () => {

    const certificate = createLeaf();

    certificate.extendedKeyUsage = null;

    expect(
      assessExtendedKeyUsage(
        certificate,
        "SERVER_AUTH"
      ).status
    ).toBe("WARNING");

  });


  it("rejects an empty EKU array", () => {

    const certificate = createLeaf();

    certificate.extendedKeyUsage = [];

    expect(
      assessExtendedKeyUsage(
        certificate,
        "SERVER_AUTH"
      ).status
    ).toBe("FAIL");

  });


  it("warns on anyExtendedKeyUsage", () => {

    const certificate = createLeaf();

    certificate.extendedKeyUsage = [
      "anyExtendedKeyUsage",
    ];

    expect(
      assessExtendedKeyUsage(
        certificate,
        "SERVER_AUTH"
      ).status
    ).toBe("WARNING");

  });


  it("recognizes serverAuth OID", () => {

    const certificate = createLeaf();

    certificate.extendedKeyUsage = [
      "1.3.6.1.5.5.7.3.1",
    ];

    expect(
      assessExtendedKeyUsage(
        certificate,
        "SERVER_AUTH"
      ).status
    ).toBe("PASS");

  });


  it("recognizes clientAuth OID", () => {

    const certificate = createLeaf();

    certificate.extendedKeyUsage = [
      "1.3.6.1.5.5.7.3.2",
    ];

    expect(
      assessExtendedKeyUsage(
        certificate,
        "CLIENT_AUTH"
      ).status
    ).toBe("PASS");

  });


  it("handles a CA without EKU metadata", () => {

    expect(
      assessExtendedKeyUsage(
        createIntermediate(),
        "SERVER_AUTH"
      ).status
    ).toBe("NOT_APPLICABLE");

  });


  it("does not assume CA EKU restrictions are valid", () => {

    const certificate = createIntermediate();

    certificate.extendedKeyUsage = [
      "clientAuth",
    ];

    expect(
      assessExtendedKeyUsage(
        certificate,
        "SERVER_AUTH"
      ).status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// Basic Constraints tests
// ==========================================

describe("Certificate Basic Constraints", () => {

  it("accepts a non-CA leaf certificate", () => {

    expect(
      assessBasicConstraints(
        createLeaf()
      ).status
    ).toBe("PASS");

  });


  it("accepts an intermediate CA", () => {

    expect(
      assessBasicConstraints(
        createIntermediate()
      ).status
    ).toBe("PASS");

  });


  it("accepts a root CA", () => {

    expect(
      assessBasicConstraints(
        modernECDSAScenario.chain[2]
      ).status
    ).toBe("PASS");

  });


  it("rejects a leaf marked as a CA", () => {

    const certificate = createLeaf();

    certificate.basicConstraints = {
      isCA: true,
      pathLength: null,
    };

    expect(
      assessBasicConstraints(certificate).status
    ).toBe("FAIL");

  });


  it("rejects an intermediate not marked as a CA", () => {

    const certificate = createIntermediate();

    certificate.basicConstraints = {
      isCA: false,
      pathLength: null,
    };

    expect(
      assessBasicConstraints(certificate).status
    ).toBe("FAIL");

  });


  it("handles absent leaf constraints metadata", () => {

    const certificate = createLeaf();

    certificate.basicConstraints = null;

    expect(
      assessBasicConstraints(certificate).status
    ).toBe("NOT_APPLICABLE");

  });


  it("handles absent CA constraints metadata", () => {

    const certificate = createIntermediate();

    certificate.basicConstraints = null;

    expect(
      assessBasicConstraints(certificate).status
    ).toBe("UNKNOWN");

  });


  it.each([-1, 1.5, Number.NaN])(
    "rejects invalid path length %s",
    pathLength => {

      const certificate = createIntermediate();

      certificate.basicConstraints = {
        isCA: true,
        pathLength,
      };

      expect(
        assessBasicConstraints(certificate).status
      ).toBe("FAIL");

    }
  );


  it("rejects path length on a non-CA certificate", () => {

    const certificate = createLeaf();

    certificate.basicConstraints = {
      isCA: false,
      pathLength: 0,
    };

    expect(
      assessBasicConstraints(certificate).status
    ).toBe("FAIL");

  });

});


// ==========================================
// Combined usage assessment tests
// ==========================================

describe("Combined Certificate Usage Assessment", () => {

  it("produces three findings per certificate", () => {

    expect(
      assessCertificateUsage(
        createLeaf(),
        "SERVER_AUTH"
      )
    ).toHaveLength(3);

  });


  it("produces nine findings for the baseline chain", () => {

    expect(
      assessChainUsage(
        modernECDSAScenario
      )
    ).toHaveLength(9);

  });


  it("passes the applicable baseline usage checks", () => {

    const findings = assessChainUsage(
      modernECDSAScenario
    );

    expect(
      findings.filter(
        finding => finding.status === "PASS"
      )
    ).toHaveLength(7);

    expect(
      findings.filter(
        finding =>
          finding.status === "NOT_APPLICABLE"
      )
    ).toHaveLength(2);

  });


  it("passes applicable mTLS usage checks", () => {

    const findings = assessChainUsage(
      mtlsClientCertificateScenario
    );

    expect(
      findings.filter(
        finding => finding.status === "FAIL"
      )
    ).toHaveLength(0);

  });


  it("handles an empty certificate chain", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    scenario.chain = [];

    expect(
      assessChainUsage(scenario)
    ).toEqual([]);

  });


  it("does not modify certificate metadata", () => {

    const scenario =
      structuredClone(modernECDSAScenario);

    const original =
      structuredClone(scenario);

    assessChainUsage(scenario);

    expect(scenario).toEqual(original);

  });

});
