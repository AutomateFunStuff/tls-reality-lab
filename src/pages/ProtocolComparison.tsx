import { useMemo, useState } from "react";

import type {
  HandshakeScenario,
} from "../types/handshake";

import type {
  ComparisonScenario,
  ComparisonStatus,
  ComparisonCategory,
} from "../types/protocolComparison";

import {
  compareHandshakes,
  DEFAULT_NETWORK_RTT_MS,
} from "../services/protocolComparisonEngine";

import {
  getHandshakeScenarios,
} from "../data/handshakeScenarios";

import "./ProtocolComparison.css";


const scenarios = getHandshakeScenarios();

type StatusFilter = "ALL" | ComparisonStatus;

type CategoryFilter = "ALL" | ComparisonCategory;

const statusFilters: StatusFilter[] = [
  "ALL",
  "SAME",
  "DIFFERENT",
  "UNKNOWN",
];

const categoryFilters: CategoryFilter[] = [
  "ALL",
  "PROTOCOL",
  "CRYPTOGRAPHY",
  "AUTHENTICATION",
  "PERFORMANCE",
  "VISIBILITY",
];


function formatLabel(value: string): string {
  return value.replaceAll("_", " ");
}


function formatDifference(value: number): string {
  return value > 0 ? `+${value}` : String(value);
}


// ==========================================
// Scenario Summary Card
// ==========================================

interface ScenarioCardProps {
  label: string;
  scenario: ComparisonScenario;
  latency: number;
  onChange: (id: string) => void;
}


function ScenarioCard({
  label,
  scenario,
  latency,
  onChange,
}: ScenarioCardProps) {

  const summary = scenario.summary;

  return (
    <article className="pc-scenario-card">

      <label htmlFor={`pc-scenario-${label}`}>
        Scenario {label}
      </label>

      <select
        id={`pc-scenario-${label}`}
        value={scenario.id}
        onChange={event =>
          onChange(event.target.value)
        }
      >
        {scenarios.map(item => (
          <option key={item.id} value={item.id}>
            {item.title}
          </option>
        ))}
      </select>

      <div className="pc-scenario-heading">
        <h2>{scenario.title}</h2>
        <span className="pc-protocol">
          {summary.protocol}
        </span>
      </div>

      <div className="pc-latency-value">
        {latency} <span>ms</span>
      </div>

      <p className="pc-muted">
        Estimated TLS handshake network latency
      </p>

      <div className="pc-metric-grid">

        <div>
          <span>Round Trips</span>
          <strong>
            {summary.estimatedRoundTrips} RTT
          </strong>
        </div>

        <div>
          <span>Protocol Messages</span>
          <strong>{summary.totalMessages}</strong>
        </div>

        <div>
          <span>Plaintext</span>
          <strong className="pc-plaintext-text">
            {summary.plaintextMessages}
          </strong>
        </div>

        <div>
          <span>Encrypted</span>
          <strong className="pc-encrypted-text">
            {summary.encryptedMessages}
          </strong>
        </div>

      </div>

      <div
        className="pc-visibility-bar"
        role="img"
        aria-label={
          `${scenario.plaintextPercentage}% plaintext, ` +
          `${scenario.encryptedPercentage}% encrypted`
        }
      >
        <div
          className="pc-plaintext-bar"
          style={{
            width: `${scenario.plaintextPercentage}%`,
          }}
        />

        <div
          className="pc-encrypted-bar"
          style={{
            width: `${scenario.encryptedPercentage}%`,
          }}
        />
      </div>

      <p className="pc-muted">
        {scenario.encryptedPercentage}% of
        protocol messages encrypted
      </p>

      <div className="pc-cipher">

        <span>Selected Cipher Suite</span>

        <code>{summary.cipherSuite}</code>

      </div>

      <div className="pc-certificate-grid">

        <div>
          <span>Server Certificate</span>
          <strong>{summary.serverAuthentication}</strong>
          <small>
            {formatLabel(
              scenario.serverCertificateVisibility
            )}
          </small>
        </div>

        <div>
          <span>Client Certificate</span>
          <strong>{summary.clientAuthentication}</strong>
          <small>
            {formatLabel(
              scenario.clientCertificateVisibility
            )}
          </small>
        </div>

      </div>

    </article>
  );

}


// ==========================================
// Handshake Timeline
// ==========================================

function HandshakeTimeline({
  scenario,
}: {
  scenario: HandshakeScenario;
}) {

  return (
    <article className="pc-timeline">

      <h3>{scenario.title}</h3>

      <div className="pc-endpoints">
        <span>CLIENT</span>
        <span>SERVER</span>
      </div>

      {scenario.messages.map(message => (

        <div
          key={message.id}
          className="pc-message"
        >

          <div className="pc-message-heading">

            <span>
              {message.id}. {message.name}
            </span>

            <span
              className={
                message.protection === "ENCRYPTED"
                  ? "pc-encrypted-text"
                  : "pc-plaintext-text"
              }
            >
              {message.protection}
            </span>

          </div>

          <div
            className={`pc-arrow ${
              message.sender === "SERVER"
                ? "pc-arrow-left"
                : "pc-arrow-right"
            } ${
              message.protection === "ENCRYPTED"
                ? "pc-arrow-encrypted"
                : "pc-arrow-plaintext"
            }`}
            aria-hidden="true"
          />

          <div className="pc-message-direction">
            {message.sender} → {message.receiver}
          </div>

        </div>

      ))}

    </article>
  );

}


// ==========================================
// Main Comparison Dashboard
// ==========================================

export default function ProtocolComparison() {

  const [leftId, setLeftId] =
    useState("tls12-full-handshake");

  const [rightId, setRightId] =
    useState("tls13-full-handshake");

  const [networkRTT, setNetworkRTT] =
    useState(DEFAULT_NETWORK_RTT_MS);

  const [statusFilter, setStatusFilter] =
    useState<StatusFilter>("ALL");

  const [categoryFilter, setCategoryFilter] =
    useState<CategoryFilter>("ALL");


  const leftScenario =
    scenarios.find(item => item.id === leftId)
    ?? scenarios[0];

  const rightScenario =
    scenarios.find(item => item.id === rightId)
    ?? scenarios[0];


  const result = useMemo(
    () => compareHandshakes(
      leftScenario,
      rightScenario,
      networkRTT
    ),
    [leftScenario, rightScenario, networkRTT]
  );


  const filteredParameters =
    result.parameters.filter(parameter => {

      const matchesStatus =
        statusFilter === "ALL" ||
        parameter.status === statusFilter;

      const matchesCategory =
        categoryFilter === "ALL" ||
        parameter.category === categoryFilter;

      return matchesStatus && matchesCategory;

    });


  function selectPair(left: string, right: string) {
    setLeftId(left);
    setRightId(right);
    setStatusFilter("ALL");
    setCategoryFilter("ALL");
  }


  const performance = result.performance;


  return (
    <main className="pc-dashboard">

      <header className="pc-header">

        <div>
          <h1>Protocol Comparison</h1>
          <p>
            Side-by-side TLS protocol and
            cryptographic intelligence
          </p>
        </div>

        <span className="pc-simulation">
          SIMULATED
        </span>

      </header>


      <section className="pc-notice">

        Compare simulated TLS handshakes.
        Differences represent scenario metadata,
        not a security ranking or live network
        measurement.

      </section>


      {/* Comparison Presets */}

      <section className="pc-panel">

        <h2>Comparison Presets</h2>

        <div className="pc-button-group">

          <button
            type="button"
            onClick={() => selectPair(
              "tls12-full-handshake",
              "tls13-full-handshake"
            )}
          >
            TLS 1.2 vs TLS 1.3
          </button>

          <button
            type="button"
            onClick={() => selectPair(
              "tls12-mutual-handshake",
              "tls13-mutual-handshake"
            )}
          >
            Mutual TLS Comparison
          </button>

          <button
            type="button"
            onClick={() => selectPair(
              "tls13-full-handshake",
              "tls13-hello-retry-handshake"
            )}
          >
            HelloRetryRequest Impact
          </button>

          <button
            type="button"
            onClick={() =>
              selectPair(rightScenario.id, leftScenario.id)
            }
          >
            Swap Scenarios
          </button>

        </div>

      </section>


      {/* Network Latency Simulator */}

      <section className="pc-panel">

        <div className="pc-section-heading">

          <div>
            <h2>Network Latency Simulator</h2>
            <p className="pc-muted">
              Adjust the assumed network round-trip time.
            </p>
          </div>

          <strong className="pc-rtt-value">
            {networkRTT} ms
          </strong>

        </div>

        <label htmlFor="pc-network-rtt">
          Network RTT
        </label>

        <input
          id="pc-network-rtt"
          type="range"
          min={0}
          max={300}
          step={1}
          value={networkRTT}
          onChange={event =>
            setNetworkRTT(Number(event.target.value))
          }
        />

        <div className="pc-range-labels">
          <span>0 ms</span>
          <span>100 ms</span>
          <span>200 ms</span>
          <span>300 ms</span>
        </div>

        <p className="pc-muted">
          Estimates exclude TCP establishment,
          certificate validation, cryptographic
          processing and application response time.
        </p>

      </section>


      {/* Scenario Cards */}

      <section className="pc-two-column">

        <ScenarioCard
          label="A"
          scenario={result.left}
          latency={performance.leftEstimatedLatencyMs}
          onChange={setLeftId}
        />

        <ScenarioCard
          label="B"
          scenario={result.right}
          latency={performance.rightEstimatedLatencyMs}
          onChange={setRightId}
        />

      </section>


      {/* Difference Metrics */}

      <section className="pc-panel">

        <h2>Scenario Differences</h2>

        <p className="pc-muted">
          All differences are calculated as
          Scenario B minus Scenario A.
        </p>

        <div className="pc-difference-grid">

          <div>
            <span>Estimated Latency</span>
            <strong>
              {formatDifference(
                performance.latencyDifferenceMs
              )} ms
            </strong>
          </div>

          <div>
            <span>Round Trips</span>
            <strong>
              {formatDifference(
                performance.roundTripDifference
              )} RTT
            </strong>
          </div>

          <div>
            <span>Protocol Messages</span>
            <strong>
              {formatDifference(
                performance.messageCountDifference
              )}
            </strong>
          </div>

          <div>
            <span>Encrypted Message Share</span>
            <strong>
              {formatDifference(
                performance.encryptedPercentagePointDifference
              )} pp
            </strong>
          </div>

        </div>

      </section>


      {/* Side-by-side Timeline */}

      <section className="pc-panel">

        <h2>Handshake Flow Comparison</h2>

        <div className="pc-legend">

          <span className="pc-plaintext-text">
            ● Plaintext
          </span>

          <span className="pc-encrypted-text">
            ● Encrypted
          </span>

        </div>

        <div className="pc-two-column">

          <HandshakeTimeline
            scenario={leftScenario}
          />

          <HandshakeTimeline
            scenario={rightScenario}
          />

        </div>

        <p className="pc-muted">
          Timelines represent message order,
          not measured timing. ChangeCipherSpec
          is included where applicable.
        </p>

      </section>


      {/* Comparison Intelligence */}

      <section className="pc-panel">

        <h2>Cryptographic Comparison Intelligence</h2>

        <div className="pc-statistics">

          <div>
            <span>Total Parameters</span>
            <strong>
              {result.statistics.totalParameters}
            </strong>
          </div>

          <div>
            <span>Matching</span>
            <strong className="pc-same-text">
              {result.statistics.sameParameters}
            </strong>
          </div>

          <div>
            <span>Different</span>
            <strong className="pc-different-text">
              {result.statistics.differentParameters}
            </strong>
          </div>

          <div>
            <span>Unknown</span>
            <strong>
              {result.statistics.unknownParameters}
            </strong>
          </div>

        </div>


        <div className="pc-filters">

          <div className="pc-button-group">

            {statusFilters.map(filter => (

              <button
                key={filter}
                type="button"
                aria-pressed={statusFilter === filter}
                className={
                  statusFilter === filter
                    ? "pc-active"
                    : ""
                }
                onClick={() => setStatusFilter(filter)}
              >
                {formatLabel(filter)}
              </button>

            ))}

          </div>

          <div className="pc-category-filter">

            <label htmlFor="pc-category">
              Category
            </label>

            <select
              id="pc-category"
              value={categoryFilter}
              onChange={event =>
                setCategoryFilter(
                  event.target.value as CategoryFilter
                )
              }
            >

              {categoryFilters.map(category => (
                <option
                  key={category}
                  value={category}
                >
                  {formatLabel(category)}
                </option>
              ))}

            </select>

          </div>

        </div>


        <p className="pc-muted">
          Showing {filteredParameters.length} of{" "}
          {result.parameters.length} parameters
        </p>


        <div className="pc-table-wrapper">

          <table className="pc-table">

            <thead>
              <tr>
                <th scope="col">Parameter</th>
                <th scope="col">Scenario A</th>
                <th scope="col">Scenario B</th>
                <th scope="col">Status</th>
              </tr>
            </thead>

            <tbody>

              {filteredParameters.map(parameter => (

                <tr key={parameter.id}>

                  <td>

                    <details>

                      <summary>
                        {parameter.label}
                      </summary>

                      <p className="pc-muted">
                        {parameter.explanation}
                      </p>

                    </details>

                  </td>

                  <td>
                    <code>{parameter.leftValue}</code>
                  </td>

                  <td>
                    <code>{parameter.rightValue}</code>
                  </td>

                  <td>

                    <span
                      className={`pc-status pc-status-${
                        parameter.status.toLowerCase()
                      }`}
                    >
                      {parameter.status}
                    </span>

                  </td>

                </tr>

              ))}

            </tbody>

          </table>

        </div>


        {filteredParameters.length === 0 && (

          <div className="pc-empty">

            <p>No matching comparison parameters.</p>

            <button
              type="button"
              onClick={() => {
                setStatusFilter("ALL");
                setCategoryFilter("ALL");
              }}
            >
              Reset Filters
            </button>

          </div>

        )}

      </section>


      <footer className="pc-footer">

        <strong>Privacy by Design</strong>

        <p>
          All comparisons use static simulated
          protocol metadata. No live connections,
          session information, private keys or
          traffic secrets are collected or stored.
        </p>

        <p>
          Matching parameters do not imply equivalent
          security. Certificate visibility describes
          the simulated message sequence.
          Encrypted message percentages are not
          percentages of encrypted network bytes.
        </p>

      </footer>

    </main>
  );

}
