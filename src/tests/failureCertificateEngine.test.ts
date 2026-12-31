import { describe, it, expect } from "vitest";

import {
  assessCertificateValidityFailure,
  assessCertificateTrustFailure,
  assessServerIdentityFailure,
  assessClientCertificatePresence,
  hasReachedCertificateStage,
  assessServerCertificateFailures,
  assessClientCertificateFailures,
  assessCertificateFailures,
} from "../services/failureCertificateEngine";

import {
  getFailureScenario,
  getDefaultFailureScenario,
} from "../data/failureScenarios";


// ==========================================
// 1. Certificate Validity - 8 tests
// ==========================================

describe("Certificate Failure Validity", () => {

  it("detects expired server certificate", () => {

    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    expect(
      assessCertificateValidityFailure(
        scenario.serverCertificate,
        "SERVER"
      )?.id
    ).toBe("server-certificate-expired");

  });

  it("detects expired client certificate", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-client-certificate"
    )!;

    scenario.clientCertificate.validity =
      "EXPIRED";

    expect(
      assessCertificateValidityFailure(
        scenario.clientCertificate,
        "CLIENT"
      )?.id
    ).toBe("client-certificate-expired");

  });

  it("detects server certificate not yet valid", () => {

    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    scenario.serverCertificate.validity =
      "NOT_YET_VALID";

    expect(
      assessCertificateValidityFailure(
        scenario.serverCertificate,
        "SERVER"
      )?.id
    ).toBe("server-certificate-not-yet-valid");

  });

  it("detects client certificate not yet valid", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-client-certificate"
    )!;

    scenario.clientCertificate.validity =
      "NOT_YET_VALID";

    expect(
      assessCertificateValidityFailure(
        scenario.clientCertificate,
        "CLIENT"
      )?.id
    ).toBe("client-certificate-not-yet-valid");

  });

  it("does not report valid certificates", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-server-certificate"
    )!;

    expect(
      assessCertificateValidityFailure(
        scenario.serverCertificate,
        "SERVER"
      )
    ).toBeNull();

  });

  it("preserves unknown validity", () => {

    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    scenario.serverCertificate.validity =
      "UNKNOWN";

    expect(
      assessCertificateValidityFailure(
        scenario.serverCertificate,
        "SERVER"
      )?.status
    ).toBe("INSUFFICIENT_EVIDENCE");

  });

  it("does not assess absent certificates", () => {

    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    expect(
      assessCertificateValidityFailure(
        scenario.clientCertificate,
        "CLIENT"
      )
    ).toBeNull();

  });

  it("does not assess unknown certificate presence", () => {

    const scenario = getDefaultFailureScenario();

    expect(
      assessCertificateValidityFailure(
        scenario.serverCertificate,
        "SERVER"
      )
    ).toBeNull();

  });

});


// ==========================================
// 2. Certificate Trust - 6 tests
// ==========================================

describe("Certificate Failure Trust", () => {

  it("detects untrusted server certificate", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-server-certificate"
    )!;

    expect(
      assessCertificateTrustFailure(
        scenario.serverCertificate,
        "SERVER"
      )?.id
    ).toBe("server-certificate-untrusted");

  });

  it("detects untrusted client certificate", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-client-certificate"
    )!;

    expect(
      assessCertificateTrustFailure(
        scenario.clientCertificate,
        "CLIENT"
      )?.id
    ).toBe("client-certificate-untrusted");

  });

  it("does not report trusted certificates", () => {

    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    expect(
      assessCertificateTrustFailure(
        scenario.serverCertificate,
        "SERVER"
      )
    ).toBeNull();

  });

  it("preserves unknown trust", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-server-certificate"
    )!;

    scenario.serverCertificate.trust =
      "UNKNOWN";

    expect(
      assessCertificateTrustFailure(
        scenario.serverCertificate,
        "SERVER"
      )?.status
    ).toBe("INSUFFICIENT_EVIDENCE");

  });

  it("does not assess trust of absent certificates", () => {

    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    expect(
      assessCertificateTrustFailure(
        scenario.clientCertificate,
        "CLIENT"
      )
    ).toBeNull();

  });

  it("provides path validation references", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-server-certificate"
    )!;

    expect(
      assessCertificateTrustFailure(
        scenario.serverCertificate,
        "SERVER"
      )?.references[0].url
    ).toContain("rfc5280");

  });

});


// ==========================================
// 3. Server Identity - 5 tests
// ==========================================

describe("Server Certificate Identity", () => {

  it("detects hostname mismatch", () => {

    const scenario = getFailureScenario(
      "failure-hostname-mismatch"
    )!;

    expect(
      assessServerIdentityFailure(scenario)?.id
    ).toBe(
      "server-certificate-identity-mismatch"
    );

  });

  it("does not report matched identity", () => {

    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    expect(
      assessServerIdentityFailure(scenario)
    ).toBeNull();

  });

  it("preserves unknown identity", () => {

    const scenario = getFailureScenario(
      "failure-hostname-mismatch"
    )!;

    scenario.serverCertificate.identity =
      "UNKNOWN";

    expect(
      assessServerIdentityFailure(scenario)?.status
    ).toBe("INSUFFICIENT_EVIDENCE");

  });

  it("respects not applicable identity", () => {

    const scenario = getFailureScenario(
      "failure-hostname-mismatch"
    )!;

    scenario.serverCertificate.identity =
      "NOT_APPLICABLE";

    expect(
      assessServerIdentityFailure(scenario)
    ).toBeNull();

  });

  it("does not assess unavailable certificates", () => {

    expect(
      assessServerIdentityFailure(
        getDefaultFailureScenario()
      )
    ).toBeNull();

  });

});


// ==========================================
// 4. Client Authentication - 7 tests
// ==========================================

describe("Required Client Authentication", () => {

  it("detects missing required certificate", () => {

    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    expect(
      assessClientCertificatePresence(scenario)?.id
    ).toBe(
      "required-client-certificate-missing"
    );

  });

  it("does not fail optional client authentication", () => {

    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    scenario.clientAuthenticationPolicy =
      "OPTIONAL";

    expect(
      assessClientCertificatePresence(scenario)
    ).toBeNull();

  });

  it("does not fail when authentication is not requested", () => {

    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    scenario.clientAuthenticationPolicy =
      "NOT_REQUESTED";

    expect(
      assessClientCertificatePresence(scenario)
    ).toBeNull();

  });

  it("does not assume unknown policy is required", () => {

    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    scenario.clientAuthenticationPolicy =
      "UNKNOWN";

    expect(
      assessClientCertificatePresence(scenario)
    ).toBeNull();

  });

  it("does not report present client certificate as missing", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-client-certificate"
    )!;

    expect(
      assessClientCertificatePresence(scenario)
    ).toBeNull();

  });

  it("preserves unknown certificate presence", () => {

    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    scenario.clientCertificate.presence =
      "UNKNOWN";

    expect(
      assessClientCertificatePresence(scenario)?.status
    ).toBe("INSUFFICIENT_EVIDENCE");

  });

  it("includes authentication policy evidence", () => {

    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    expect(
      assessClientCertificatePresence(scenario)
        ?.evidence.some(
          item =>
            item.source === "AUTHENTICATION_POLICY"
        )
    ).toBe(true);

  });

});


// ==========================================
// 5. Handshake Stage Awareness - 6 tests
// ==========================================

describe("Certificate Failure Stage Awareness", () => {

  it("detects server certificate stage", () => {

    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    expect(
      hasReachedCertificateStage(
        scenario,
        "SERVER"
      )
    ).toBe(true);

  });

  it("detects client certificate stage", () => {

    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    expect(
      hasReachedCertificateStage(
        scenario,
        "CLIENT"
      )
    ).toBe(true);

  });

  it("does not reach certificate stage on cipher failure", () => {

    expect(
      hasReachedCertificateStage(
        getDefaultFailureScenario(),
        "SERVER"
      )
    ).toBe(false);

  });

  it("does not assess server certificate before its stage", () => {

    const scenario = getDefaultFailureScenario();

    scenario.serverCertificate.presence =
      "PRESENT";

    scenario.serverCertificate.validity =
      "EXPIRED";

    expect(
      assessServerCertificateFailures(scenario)
    ).toEqual([]);

  });

  it("does not assess client certificate before its stage", () => {

    const scenario = getDefaultFailureScenario();

    scenario.clientAuthenticationPolicy =
      "REQUIRED";

    scenario.clientCertificate.presence =
      "ABSENT";

    expect(
      assessClientCertificateFailures(scenario)
    ).toEqual([]);

  });

  it("does not assess client authentication when not requested", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-client-certificate"
    )!;

    scenario.clientAuthenticationPolicy =
      "NOT_REQUESTED";

    expect(
      assessClientCertificateFailures(scenario)
    ).toEqual([]);

  });

});


// ==========================================
// 6. Consolidated Assessment - 8 tests
// ==========================================

describe("Consolidated Certificate Failures", () => {

  it("identifies expired server certificate", () => {

    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    expect(
      assessCertificateFailures(scenario)
        .map(item => item.id)
    ).toEqual([
      "server-certificate-expired",
    ]);

  });

  it("identifies untrusted server certificate", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-server-certificate"
    )!;

    expect(
      assessCertificateFailures(scenario)
        .map(item => item.id)
    ).toEqual([
      "server-certificate-untrusted",
    ]);

  });

  it("identifies hostname mismatch", () => {

    const scenario = getFailureScenario(
      "failure-hostname-mismatch"
    )!;

    expect(
      assessCertificateFailures(scenario)
        .map(item => item.id)
    ).toEqual([
      "server-certificate-identity-mismatch",
    ]);

  });

  it("identifies missing client certificate", () => {

    const scenario = getFailureScenario(
      "failure-missing-client-certificate"
    )!;

    expect(
      assessCertificateFailures(scenario)
        .map(item => item.id)
    ).toEqual([
      "required-client-certificate-missing",
    ]);

  });

  it("identifies untrusted client certificate", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-client-certificate"
    )!;

    expect(
      assessCertificateFailures(scenario)
        .map(item => item.id)
    ).toEqual([
      "client-certificate-untrusted",
    ]);

  });

  it("preserves multiple certificate problems", () => {

    const scenario = getFailureScenario(
      "failure-expired-server-certificate"
    )!;

    scenario.serverCertificate.trust =
      "UNTRUSTED";

    expect(
      assessCertificateFailures(scenario)
        .map(item => item.id)
    ).toEqual([
      "server-certificate-expired",
      "server-certificate-untrusted",
    ]);

  });

  it("does not infer certificate failure from cipher failure", () => {

    expect(
      assessCertificateFailures(
        getDefaultFailureScenario()
      )
    ).toEqual([]);

  });

  it("does not mutate the input scenario", () => {

    const scenario = getFailureScenario(
      "failure-untrusted-client-certificate"
    )!;

    const original =
      structuredClone(scenario);

    assessCertificateFailures(scenario);

    expect(scenario).toEqual(original);

  });

});
