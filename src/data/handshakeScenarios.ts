
import type {
  HandshakeScenario,
} from "../types/handshake";

import {
  tls13Handshake,
} from "./tls13Handshake";

import {
  tls12Handshake,
} from "./tls12Handshake";

import {
  tls13MutualHandshake,
} from "./tls13MutualHandshake";

import {
  tls12MutualHandshake,
} from "./tls12MutualHandshake";

import {
  tls13HelloRetryHandshake,
} from "./tls13HelloRetryHandshake";


// ==========================================
// Centralized scenario registry
// ==========================================

const registeredScenarios:
  HandshakeScenario[] = [

    tls13Handshake,

    tls12Handshake,

    tls13MutualHandshake,

    tls12MutualHandshake,

    tls13HelloRetryHandshake,

  ].map(
    scenario => structuredClone(scenario)
  );


// ==========================================
// Default scenario
// ==========================================

export const DEFAULT_HANDSHAKE_SCENARIO_ID =
  tls13Handshake.id;


// ==========================================
// Retrieve all registered scenarios
// ==========================================

export function getHandshakeScenarios():
  HandshakeScenario[] {

  return structuredClone(
    registeredScenarios
  );

}


// ==========================================
// Retrieve a specific scenario
// ==========================================

export function getHandshakeScenario(
  id: string
): HandshakeScenario | undefined {

  const scenario = registeredScenarios.find(
    item => item.id === id
  );

  return scenario
    ? structuredClone(scenario)
    : undefined;

}


// ==========================================
// Retrieve default scenario
// ==========================================

export function getDefaultHandshakeScenario():
  HandshakeScenario {

  const scenario = getHandshakeScenario(
    DEFAULT_HANDSHAKE_SCENARIO_ID
  );

  if (!scenario) {

    throw new Error(
      "Default handshake scenario is missing."
    );

  }

  return scenario;

}
