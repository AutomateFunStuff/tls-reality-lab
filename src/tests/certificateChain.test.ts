
import { describe, expect, it } from "vitest";

import {
  modernECDSAScenario,
  untrustedCertificateScenario,
} from "../data/certificateScenarios";

import {
  assessChainStructure,
  assessIssuerConsistency,
  assessParentAuthorization,
  assessPathLength,
  assessCertificateTrust,
  assessCertificateRevocation,
  assessCertificateChain,
} from "../services/certificateChainEngine";


function createScenario() {

  return structuredClone(
    modernECDSAScenario
  );

}


// ==========================================
// Chain structure tests
// ==========================================

describe("Certificate Chain Structure", () => {

  it("accepts the baseline chain", () => {

    expect(
      assessChainStructure(
        createScenario().chain
      ).status
    ).toBe("PASS");

  });


  it("handles an empty chain", () => {

    expect(
      assessChainStructure([]).status
    ).toBe("UNKNOWN");

  });


  it("rejects a missing leaf certificate", () => {

    const chain =
      createScenario().chain.slice(1);

    expect(
      assessChainStructure(chain).status
    ).toBe("FAIL");

  });


  it("rejects multiple leaf certificates", () => {

    const { chain } = createScenario();

    chain.push(
      structuredClone(chain[0])
    );

    expect(
      assessChainStructure(chain).status
    ).toBe("FAIL");

  });


  it("rejects duplicate certificate identifiers", () => {

    const { chain } = createScenario();

    chain[1].id = chain[0].id;

    expect(
      assessChainStructure(chain).status
    ).toBe("FAIL");

  });


  it("rejects incorrect leaf ordering", () => {

    const { chain } = createScenario();

    [chain[0], chain[1]] =
      [chain[1], chain[0]];

    expect(
      assessChainStructure(chain).status
    ).toBe("FAIL");

  });


  it("rejects incorrect root ordering", () => {

    const { chain } = createScenario();

    [chain[1], chain[2]] =
      [chain[2], chain[1]];

    expect(
      assessChainStructure(chain).status
    ).toBe("FAIL");

  });


  it("does not automatically fail a missing root", () => {

    const { chain } = createScenario();

    chain.pop();

    expect(
      assessChainStructure(chain).status
    ).toBe("UNKNOWN");

  });


  it("rejects multiple root certificates", () => {

    const { chain } = createScenario();

    chain.push({

      ...structuredClone(chain[2]),

      id: "second-root",

    });

    expect(
      assessChainStructure(chain).status
    ).toBe("FAIL");

  });

});


// ==========================================
// Issuer consistency tests
// ==========================================

describe("Certificate Issuer Consistency", () => {

  it("checks both issuer relationships", () => {

    const findings =
      assessIssuerConsistency(
        createScenario().chain
      );

    expect(findings).toHaveLength(2);

    expect(
      findings.every(
        item => item.status === "PASS"
      )
    ).toBe(true);

  });


  it("detects an issuer mismatch", () => {

    const { chain } = createScenario();

    chain[0].issuer.distinguishedName =
      "CN=Different CA";

    expect(
      assessIssuerConsistency(chain)[0].status
    ).toBe("FAIL");

  });


  it("detects a missing intermediate relationship", () => {

    const { chain } = createScenario();

    chain.splice(1, 1);

    expect(
      assessIssuerConsistency(chain)[0].status
    ).toBe("FAIL");

  });


  it("handles missing issuer metadata", () => {

    const { chain } = createScenario();

    chain[0].issuer.distinguishedName = "";

    expect(
      assessIssuerConsistency(chain)[0].status
    ).toBe("UNKNOWN");

  });


  it("handles a single certificate", () => {

    const { chain } = createScenario();

    expect(
      assessIssuerConsistency([chain[0]])
    ).toEqual([]);

  });

});


// ==========================================
// Parent authorization tests
// ==========================================

describe("Parent CA Authorization", () => {

  it("accepts authorized parent CAs", () => {

    const findings =
      assessParentAuthorization(
        createScenario().chain
      );

    expect(findings).toHaveLength(2);

    expect(
      findings.every(
        item => item.status === "PASS"
      )
    ).toBe(true);

  });


  it("rejects a parent not marked as a CA", () => {

    const { chain } = createScenario();

    chain[1].basicConstraints = {
      isCA: false,
      pathLength: null,
    };

    expect(
      assessParentAuthorization(chain)[0].status
    ).toBe("FAIL");

  });


  it("rejects a parent without certificate signing usage", () => {

    const { chain } = createScenario();

    chain[1].keyUsage = [
      "digitalSignature",
    ];

    expect(
      assessParentAuthorization(chain)[0].status
    ).toBe("FAIL");

  });


  it("handles missing CA constraints", () => {

    const { chain } = createScenario();

    chain[1].basicConstraints = null;

    expect(
      assessParentAuthorization(chain)[0].status
    ).toBe("UNKNOWN");

  });


  it("handles missing CA Key Usage", () => {

    const { chain } = createScenario();

    chain[1].keyUsage = null;

    expect(
      assessParentAuthorization(chain)[0].status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// Path length tests
// ==========================================

describe("Certificate CA Path Length", () => {

  it("accepts the baseline path length", () => {

    const findings =
      assessPathLength(
        createScenario().chain
      );

    expect(findings).toHaveLength(2);

    expect(
      findings.every(
        item => item.status === "PASS"
      )
    ).toBe(true);

  });


  it("detects a root path length violation", () => {

    const { chain } = createScenario();

    chain[2].basicConstraints = {
      isCA: true,
      pathLength: 0,
    };

    expect(
      assessPathLength(chain)[1].status
    ).toBe("FAIL");

  });


  it("excludes self-issued intermediate CAs", () => {

    const { chain } = createScenario();

    chain[1].selfIssued = true;

    chain[2].basicConstraints = {
      isCA: true,
      pathLength: 0,
    };

    expect(
      assessPathLength(chain)[1].status
    ).toBe("PASS");

  });


  it("handles uncertain self-issued metadata", () => {

    const { chain } = createScenario();

    chain[1].selfIssued = null;

    chain[2].basicConstraints = {
      isCA: true,
      pathLength: 0,
    };

    expect(
      assessPathLength(chain)[1].status
    ).toBe("UNKNOWN");

  });


  it("handles unrestricted path length", () => {

    const { chain } = createScenario();

    chain[2].basicConstraints = {
      isCA: true,
      pathLength: null,
    };

    expect(
      assessPathLength(chain)[1].status
    ).toBe("NOT_APPLICABLE");

  });


  it("rejects negative path length", () => {

    const { chain } = createScenario();

    chain[2].basicConstraints = {
      isCA: true,
      pathLength: -1,
    };

    expect(
      assessPathLength(chain)[1].status
    ).toBe("FAIL");

  });


  it("handles missing CA constraints", () => {

    const { chain } = createScenario();

    chain[2].basicConstraints = null;

    expect(
      assessPathLength(chain)[1].status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// Trust assessment tests
// ==========================================

describe("Reported Certificate Trust", () => {

  it("does not treat assumed trust as verified", () => {

    expect(
      assessCertificateTrust(
        createScenario()
      ).status
    ).toBe("UNKNOWN");

  });


  it("detects reported untrusted certificates", () => {

    expect(
      assessCertificateTrust(
        untrustedCertificateScenario
      ).status
    ).toBe("FAIL");

  });


  it("accepts externally reported verified trust", () => {

    const scenario = createScenario();

    scenario.source = "OBSERVED";

    scenario.trustStatus = "VERIFIED";

    expect(
      assessCertificateTrust(scenario).status
    ).toBe("PASS");

  });


  it("does not accept simulated verified trust", () => {

    const scenario = createScenario();

    scenario.trustStatus = "VERIFIED";

    expect(
      assessCertificateTrust(scenario).status
    ).toBe("UNKNOWN");

  });


  it("handles unknown trust", () => {

    const scenario = createScenario();

    scenario.trustStatus = "UNKNOWN";

    expect(
      assessCertificateTrust(scenario).status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// Revocation tests
// ==========================================

describe("Reported Certificate Revocation", () => {

  it("recognizes reported good status", () => {

    const { chain } = createScenario();

    chain[0].revocationStatus = "GOOD";

    expect(
      assessCertificateRevocation(chain[0]).status
    ).toBe("PASS");

  });


  it("detects reported revoked status", () => {

    const { chain } = createScenario();

    chain[0].revocationStatus = "REVOKED";

    expect(
      assessCertificateRevocation(chain[0]).status
    ).toBe("FAIL");

  });


  it("does not pass unchecked revocation", () => {

    const { chain } = createScenario();

    expect(
      assessCertificateRevocation(chain[0]).status
    ).toBe("UNKNOWN");

  });


  it("handles unknown revocation status", () => {

    const { chain } = createScenario();

    chain[0].revocationStatus = "UNKNOWN";

    expect(
      assessCertificateRevocation(chain[0]).status
    ).toBe("UNKNOWN");

  });

});


// ==========================================
// Combined chain assessment
// ==========================================

describe("Combined Certificate Chain Assessment", () => {

  it("produces eleven baseline findings", () => {

    expect(
      assessCertificateChain(
        createScenario()
      )
    ).toHaveLength(11);

  });


  it("does not report baseline chain failures", () => {

    const findings =
      assessCertificateChain(
        createScenario()
      );

    expect(
      findings.filter(
        item => item.status === "FAIL"
      )
    ).toHaveLength(0);

  });


  it("preserves unknown trust and revocation", () => {

    const findings =
      assessCertificateChain(
        createScenario()
      );

    expect(
      findings.filter(
        item => item.status === "UNKNOWN"
      )
    ).toHaveLength(4);

  });


  it("handles an empty chain safely", () => {

    const scenario = createScenario();

    scenario.chain = [];

    const findings =
      assessCertificateChain(scenario);

    expect(findings).toHaveLength(2);

    expect(
      findings.every(
        item => item.status === "UNKNOWN"
      )
    ).toBe(true);

  });


  it("skips relationship checks for invalid structure", () => {

    const scenario = createScenario();

    scenario.chain[0].role =
      "INTERMEDIATE";

    const findings =
      assessCertificateChain(scenario);

    expect(
      findings.some(
        item =>
          item.id === "chain-structure" &&
          item.status === "FAIL"
      )
    ).toBe(true);

    expect(
      findings.some(
        item =>
          item.id.startsWith(
            "issuer-consistency-"
          )
      )
    ).toBe(false);

  });


  it("does not modify certificate metadata", () => {

    const scenario = createScenario();

    const original =
      structuredClone(scenario);

    assessCertificateChain(scenario);

    expect(scenario).toEqual(original);

  });

});
