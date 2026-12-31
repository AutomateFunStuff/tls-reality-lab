
import {
  describe,
  expect,
  it,
} from "vitest";

import {

  DEFAULT_HANDSHAKE_SCENARIO_ID,

  getHandshakeScenarios,

  getHandshakeScenario,

  getDefaultHandshakeScenario,

} from "../data/handshakeScenarios";

import {
  tls13Handshake,
} from "../data/tls13Handshake";


// ==========================================
// Registry validation — 10 tests
// ==========================================

describe("Handshake Scenario Registry", () => {

  it("registers five scenarios", () => {

    expect(getHandshakeScenarios())
      .toHaveLength(5);

  });

  it("uses unique scenario identifiers", () => {

    const ids = getHandshakeScenarios()
      .map(scenario => scenario.id);

    expect(new Set(ids).size)
      .toBe(ids.length);

  });

  it("registers two TLS 1.2 scenarios", () => {

    expect(
      getHandshakeScenarios().filter(
        scenario =>
          scenario.version === "TLS 1.2"
      )
    ).toHaveLength(2);

  });

  it("registers three TLS 1.3 scenarios", () => {

    expect(
      getHandshakeScenarios().filter(
        scenario =>
          scenario.version === "TLS 1.3"
      )
    ).toHaveLength(3);

  });

  it("registers two mutual TLS scenarios", () => {

    expect(
      getHandshakeScenarios().filter(
        scenario =>
          scenario.messages.some(
            message =>
              message.name ===
              "CertificateRequest"
          )
      )
    ).toHaveLength(2);

  });

  it("registers one HelloRetryRequest scenario", () => {

    expect(
      getHandshakeScenarios().filter(
        scenario =>
          scenario.messages.some(
            message =>
              message.name ===
              "HelloRetryRequest"
          )
      )
    ).toHaveLength(1);

  });

  it("contains only simulated scenarios", () => {

    expect(
      getHandshakeScenarios().every(
        scenario =>
          scenario.source === "SIMULATED"
      )
    ).toBe(true);

  });

  it("contains nonempty message sequences", () => {

    expect(
      getHandshakeScenarios().every(
        scenario =>
          scenario.messages.length > 0
      )
    ).toBe(true);

  });

  it("uses sequential message identifiers", () => {

    for (
      const scenario of getHandshakeScenarios()
    ) {

      expect(
        scenario.messages.map(
          message => message.id
        )
      ).toEqual(
        scenario.messages.map(
          (_, index) => index + 1
        )
      );

    }

  });

  it("preserves scenario ordering", () => {

    expect(
      getHandshakeScenarios().map(
        scenario => scenario.id
      )
    ).toEqual([

      "tls13-full-handshake",

      "tls12-full-handshake",

      "tls13-mutual-handshake",

      "tls12-mutual-handshake",

      "tls13-hello-retry-handshake",

    ]);

  });

});


// ==========================================
// Scenario retrieval — 10 tests
// ==========================================

describe("Handshake Scenario Retrieval", () => {

  it.each([

    "tls13-full-handshake",

    "tls12-full-handshake",

    "tls13-mutual-handshake",

    "tls12-mutual-handshake",

    "tls13-hello-retry-handshake",

  ])(
    "retrieves %s",
    id => {

      expect(
        getHandshakeScenario(id)?.id
      ).toBe(id);

    }
  );

  it("rejects an unknown identifier", () => {

    expect(
      getHandshakeScenario("unknown")
    ).toBeUndefined();

  });

  it("rejects an empty identifier", () => {

    expect(
      getHandshakeScenario("")
    ).toBeUndefined();

  });

  it("uses TLS 1.3 as the default", () => {

    expect(
      DEFAULT_HANDSHAKE_SCENARIO_ID
    ).toBe(tls13Handshake.id);

  });

  it("retrieves the default scenario", () => {

    expect(
      getDefaultHandshakeScenario().id
    ).toBe(
      DEFAULT_HANDSHAKE_SCENARIO_ID
    );

  });

  it("preserves default scenario metadata", () => {

    expect(
      getDefaultHandshakeScenario()
    ).toEqual(tls13Handshake);

  });

});


// ==========================================
// Mutation isolation — 5 tests
// ==========================================

describe("Handshake Registry Isolation", () => {

  it("returns independent scenario arrays", () => {

    expect(
      getHandshakeScenarios()
    ).not.toBe(
      getHandshakeScenarios()
    );

  });

  it("returns independent scenario objects", () => {

    expect(
      getDefaultHandshakeScenario()
    ).not.toBe(
      getDefaultHandshakeScenario()
    );

  });

  it("protects the registry from array mutation", () => {

    const scenarios =
      getHandshakeScenarios();

    scenarios.pop();

    expect(
      getHandshakeScenarios()
    ).toHaveLength(5);

  });

  it("protects the registry from nested mutation", () => {

    const scenario =
      getDefaultHandshakeScenario();

    scenario.messages[0].fields[0].value =
      "Modified";

    expect(
      getDefaultHandshakeScenario()
        .messages[0].fields[0].value
    ).toBe(
      tls13Handshake
        .messages[0].fields[0].value
    );

  });

  it("does not modify the original dataset", () => {

    const scenario =
      getDefaultHandshakeScenario();

    scenario.messages.pop();

    expect(
      tls13Handshake.messages
    ).toHaveLength(7);

    expect(
      getDefaultHandshakeScenario().messages
    ).toHaveLength(7);

  });

});
