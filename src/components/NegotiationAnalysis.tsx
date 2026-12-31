import { useState } from "react";

import { analyzeNegotiation } from "../services/negotiationEngine";

import type {
  HandshakeScenario,
} from "../types/handshake";

import type {
  NegotiationStatus,
  NegotiationParameter,
} from "../types/negotiation";

import "./NegotiationAnalysis.css";


interface NegotiationAnalysisProps {
  scenario: HandshakeScenario;
  scenarios: HandshakeScenario[];
  onScenarioChange: (id: string) => void;
}

type Filter = "ALL" | NegotiationStatus;

const filters: Filter[] = [
  "ALL",
  "MATCHED",
  "MISMATCH",
  "UNKNOWN",
];


function getParameterLabels(
  parameter: NegotiationParameter
) {

  switch (parameter.id) {

    case "client-signature-scheme":
      return {
        offered: "Server Requested",
        selected: "Client Used",
        unused: "Other Requested Schemes",
      };

    case "hrr-requested-group":
      return {
        offered: "Initial Supported Groups",
        selected: "Requested Group",
        unused: "Other Supported Groups",
      };

    case "hrr-initial-key-share":
      return {
        offered: "Initial Key Share Groups",
        selected: "Requested Group",
        unused: "Other Initial Groups",
      };

    case "hrr-retry-key-share":
      return {
        offered: "Retry Key Share Groups",
        selected: "Requested Group",
        unused: "Other Retry Groups",
      };

    case "hrr-final-group":
      return {
        offered: "Expected Group",
        selected: "Final Selected Group",
        unused: "Other Expected Values",
      };

    case "hrr-cipher-consistency":
      return {
        offered: "HRR Cipher Suite",
        selected: "Final Cipher Suite",
        unused: "Other Expected Values",
      };

    case "hrr-count":
      return {
        offered: "Permitted Retry Count",
        selected: "Recorded Retry Count",
        unused: "Other Expected Values",
      };

    default:
      return {
        offered: "Client Offered",
        selected: "Server Selected / Used",
        unused: "Not Selected",
      };

  }

}


function ParameterCard({
  parameter,
}: {
  parameter: NegotiationParameter;
}) {

  const labels = getParameterLabels(parameter);

  const isRetryCheck =
    parameter.id.startsWith("hrr-");

  return (

    <details className="negotiation-card">

      <summary>

        <div>

          <h3>{parameter.name}</h3>

          <code className="selected-value">
            {parameter.selected ?? "Selection unknown"}
          </code>

        </div>

        <span
          className={`negotiation-status ${
            parameter.status.toLowerCase()
          }`}
        >
          {parameter.status}
        </span>

      </summary>

      <div className="negotiation-details">

        <div className="negotiation-column">

          <h4>{labels.offered}</h4>

          {parameter.offered.length > 0 ? (

            parameter.offered.map(value => (

              <code
                className="offered-value"
                key={value}
              >
                {value}
              </code>

            ))

          ) : (

            <p>No comparison information available.</p>

          )}

        </div>

        <div className="negotiation-column">

          <h4>{labels.selected}</h4>

          <code className="selected-value">
            {parameter.selected ?? "Unknown"}
          </code>

        </div>

        <div className="negotiation-column">

          {isRetryCheck ? (

            <>

              <h4>Consistency Result</h4>

              <span
                className={`negotiation-status ${
                  parameter.status.toLowerCase()
                }`}
              >
                {parameter.status}
              </span>

              <p>
                {parameter.status === "MATCHED"
                  ? "The modeled consistency check passed."
                  : parameter.status === "MISMATCH"
                    ? "Inconsistent metadata detected."
                    : "Insufficient metadata for validation."}
              </p>

            </>

          ) : (

            <>

              <h4>{labels.unused}</h4>

              {!parameter.selected ? (

                <p>Selection unknown.</p>

              ) : parameter.notSelected.length > 0 ? (

                parameter.notSelected.map(value => (

                  <code
                    className="unused-value"
                    key={value}
                  >
                    {value}
                  </code>

                ))

              ) : (

                <p>
                  {parameter.offered.length > 0
                    ? "None"
                    : "Offer information unavailable"}
                </p>

              )}

            </>

          )}

        </div>

      </div>

      <div className="negotiation-explanation">

        <h4>Technical Analysis</h4>

        <p>{parameter.explanation}</p>

        <p className="muted">
          Metadata source: {parameter.sourceMessage}
        </p>

      </div>

    </details>

  );

}


function ParameterGroup({
  title,
  description,
  parameters,
}: {
  title: string;
  description: string;
  parameters: NegotiationParameter[];
}) {

  if (parameters.length === 0) {
    return null;
  }

  return (

    <section className="negotiation-group">

      <div className="negotiation-group-heading">

        <h3>{title}</h3>

        <span>
          {parameters.length} checks
        </span>

      </div>

      <p className="muted">{description}</p>

      <div className="negotiation-parameters">

        {parameters.map(parameter => (

          <ParameterCard
            key={parameter.id}
            parameter={parameter}
          />

        ))}

      </div>

    </section>

  );

}


export default function NegotiationAnalysis({
  scenario,
  scenarios,
  onScenarioChange,
}: NegotiationAnalysisProps) {

  const [filter, setFilter] =
    useState<Filter>("ALL");

  const result = analyzeNegotiation(scenario);

  const visibleParameters =
    result.parameters.filter(
      parameter =>
        filter === "ALL" ||
        parameter.status === filter
    );

  const coreParameters =
    visibleParameters.filter(
      parameter =>
        !parameter.id.startsWith("hrr-") &&
        parameter.id !== "client-signature-scheme"
    );

  const clientParameters =
    visibleParameters.filter(
      parameter =>
        parameter.id === "client-signature-scheme"
    );

  const retryParameters =
    visibleParameters.filter(
      parameter =>
        parameter.id.startsWith("hrr-")
    );

  const hasClientAuthentication =
    result.parameters.some(
      parameter =>
        parameter.id === "client-signature-scheme"
    );

  const hasRetry =
    result.parameters.some(
      parameter =>
        parameter.id.startsWith("hrr-")
    );


  return (

    <section className="negotiation-analysis">

      <header className="negotiation-header">

        <div>

          <h2>Negotiation Intelligence</h2>

          <p>
            Protocol-aware analysis of TLS capabilities,
            selected algorithms and authentication metadata.
          </p>

        </div>

        <span className="simulation-label">
          {result.source}
        </span>

      </header>


      <section className="negotiation-scenario-selector">

        <label htmlFor="negotiation-scenario">
          Handshake Scenario
        </label>

        <select
          id="negotiation-scenario"
          value={scenario.id}
          onChange={event => {
            setFilter("ALL");
            onScenarioChange(event.target.value);
          }}
        >

          {scenarios.map(item => (

            <option key={item.id} value={item.id}>
              {item.title}
            </option>

          ))}

        </select>

        <p className="muted">
          {scenario.description}
        </p>

        <div className="negotiation-scenario-tags">

          <span>{scenario.version}</span>

          <span>
            {hasClientAuthentication
              ? "Client Authentication Requested"
              : "Server Authentication"}
          </span>

          {hasRetry && (
            <span>HelloRetryRequest</span>
          )}

        </div>

      </section>


      <section
        className="negotiation-stats"
        aria-live="polite"
      >

        <div className="negotiation-stat">
          <span>Total Parameters</span>
          <strong>{result.totalParameters}</strong>
        </div>

        <div className="negotiation-stat matched">
          <span>Matched</span>
          <strong>{result.matchedParameters}</strong>
        </div>

        <div className="negotiation-stat mismatch">
          <span>Mismatched</span>
          <strong>{result.mismatchedParameters}</strong>
        </div>

        <div className="negotiation-stat unknown">
          <span>Unknown</span>
          <strong>{result.unknownParameters}</strong>
        </div>

      </section>


      <div className="negotiation-filters">

        {filters.map(item => (

          <button
            key={item}
            type="button"
            aria-pressed={filter === item}
            className={
              filter === item
                ? "filter-button active"
                : "filter-button"
            }
            onClick={() => setFilter(item)}
          >
            {item}
          </button>

        ))}

      </div>

      <p className="muted">
        Showing {visibleParameters.length} of{" "}
        {result.totalParameters} checks
      </p>


      <ParameterGroup
        title="Core TLS Negotiation"
        description={
          "Protocol, cipher suite, key exchange, " +
          "server authentication and application protocol."
        }
        parameters={coreParameters}
      />


      <ParameterGroup
        title="Client Authentication Intelligence"
        description={
          "Compares server-requested signature schemes " +
          "with the client's authentication metadata."
        }
        parameters={clientParameters}
      />


      <ParameterGroup
        title="HelloRetryRequest Intelligence"
        description={
          "Evaluates group selection, retry key share " +
          "metadata, cipher consistency and retry count."
        }
        parameters={retryParameters}
      />


      {visibleParameters.length === 0 && (

        <div className="negotiation-empty">

          <p>No parameters match this filter.</p>

          <button
            type="button"
            className="filter-button"
            onClick={() => setFilter("ALL")}
          >
            Reset Filters
          </button>

        </div>

      )}


      <div className="negotiation-notice">

        <h3>Understanding the Results</h3>

        <p>
          MATCHED indicates that the relevant modeled
          negotiation or consistency check passed.
          It does not establish handshake integrity,
          certificate trust or connection security.
        </p>

        <p>
          MISMATCH indicates inconsistent metadata.
          UNKNOWN indicates insufficient information.
        </p>

        <p>
          These results use simulated handshake metadata.
          No live TLS connections are made and no session
          information is collected or stored.
        </p>

      </div>

    </section>

  );

}
