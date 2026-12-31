import { useMemo, useState } from "react";

import {
  getFailureScenarios,
  DEFAULT_FAILURE_SCENARIO_ID,
} from "../data/failureScenarios";

import {
  assessFailureWithRemediation,
} from "../services/failureRemediationEngine";

import "./FailureIntelligence.css";

const scenarios = getFailureScenarios();

function formatLabel(value: string) {
  return value.replaceAll("_", " ");
}

function displayValues(values: string[] | null) {
  if (values === null) return "Unknown";
  if (values.length === 0) return "None reported";
  return values.join(", ");
}

export default function FailureIntelligence() {
  const [scenarioId, setScenarioId] = useState(
    DEFAULT_FAILURE_SCENARIO_ID
  );

  const scenario =
    scenarios.find(item => item.id === scenarioId)
    ?? scenarios[0];

  const result = useMemo(
    () => assessFailureWithRemediation(scenario),
    [scenario]
  );

  const primary = result.rootCauses.find(
    item => item.id === result.primaryRootCauseId
  );

  const capabilities = [
    {
      label: "TLS versions",
      client: scenario.clientCapabilities.supportedVersions,
      server: scenario.serverCapabilities.supportedVersions,
    },
    {
      label: "Cipher suites",
      client: scenario.clientCapabilities.cipherSuites,
      server: scenario.serverCapabilities.cipherSuites,
    },
    {
      label: "Supported groups",
      client: scenario.clientCapabilities.supportedGroups,
      server: scenario.serverCapabilities.supportedGroups,
    },
    {
      label: "Signature algorithms",
      client: scenario.clientCapabilities.signatureAlgorithms,
      server: scenario.serverCapabilities.signatureAlgorithms,
    },
    {
      label: "Application protocols",
      client: scenario.clientCapabilities.applicationProtocols,
      server: scenario.serverCapabilities.applicationProtocols,
    },
  ];

  const summary = [
    ["Total findings", result.summary.totalRootCauses],
    ["Supported", result.summary.supportedRootCauses],
    ["Possible", result.summary.possibleRootCauses],
    ["Insufficient evidence", result.summary.insufficientEvidence],
    ["Contradicted", result.summary.contradictedRootCauses],
    ["Remediations", result.summary.totalRemediations],
  ];

  return (
    <main className="fi-page">
      <header className="fi-header">
        <div>
          <span className="fi-eyebrow">
            TLS REALITY LAB
          </span>
          <h1>Failure Intelligence</h1>
          <p>
            Evidence-based TLS failure diagnosis
            and remediation intelligence.
          </p>
        </div>
        <span className="fi-tag">SIMULATED</span>
      </header>

      <section className="fi-panel">
        <label htmlFor="fi-scenario">
          Failure scenario
        </label>
        <select
          id="fi-scenario"
          value={scenario.id}
          onChange={event =>
            setScenarioId(event.target.value)
          }
        >
          {scenarios.map(item => (
            <option key={item.id} value={item.id}>
              {item.title}
            </option>
          ))}
        </select>
        <p>{scenario.description}</p>
      </section>

      <section
        className="fi-metrics"
        aria-label="Diagnostic summary"
      >
        {summary.map(([label, value]) => (
          <div className="fi-metric" key={label}>
            <span>{label}</span>
            <strong>{value}</strong>
          </div>
        ))}
      </section>

      <div className="fi-grid">
        <section className="fi-panel">
          <h2>TLS Alert Intelligence</h2>

          {result.alert ? (
            <>
              <div className="fi-alert-code">
                {result.alert.code ?? "Unknown"}
              </div>
              <h3>{result.alert.description}</h3>

              <dl className="fi-properties">
                <dt>Level</dt>
                <dd>{result.alert.level}</dd>

                <dt>Reporting endpoint</dt>
                <dd>
                  {result.reportingEndpoint ?? "Unknown"}
                </dd>

                <dt>Receiving endpoint</dt>
                <dd>
                  {result.alert.receiver ?? "Unknown"}
                </dd>

                <dt>Visibility</dt>
                <dd>{result.alert.visibility}</dd>

                <dt>Reported failure stage</dt>
                <dd>
                  {formatLabel(result.failureStage)}
                </dd>
              </dl>
            </>
          ) : (
            <p>No TLS alert was reported.</p>
          )}
        </section>

        <section className="fi-panel">
          <h2>Root Cause Summary</h2>

          <span className="fi-tag">
            {formatLabel(result.status)}
          </span>

          {primary ? (
            <>
              <h3>{primary.title}</h3>
              <p>{primary.description}</p>

              <dl className="fi-properties">
                <dt>Category</dt>
                <dd>{formatLabel(primary.category)}</dd>

                <dt>Confidence</dt>
                <dd>{primary.confidence}</dd>

                <dt>Severity</dt>
                <dd>{primary.severity}</dd>
              </dl>
            </>
          ) : (
            <p>
              A unique primary root cause
              has not been established.
              Review the diagnostic findings below.
            </p>
          )}

          <p className="fi-muted">
            Assessment based on simulated metadata.
          </p>
        </section>
      </div>

      <section className="fi-panel">
        <h2>Endpoint Capability Comparison</h2>
        <div className="fi-table-wrap">
          <table className="fi-table">
            <thead>
              <tr>
                <th>Capability</th>
                <th>Client</th>
                <th>Server</th>
                <th>Common values</th>
              </tr>
            </thead>
            <tbody>
              {capabilities.map(item => {
                const common =
                  item.client === null ||
                  item.server === null
                    ? null
                    : item.client.filter(value =>
                        item.server?.includes(value)
                      );

                return (
                  <tr key={item.label}>
                    <th scope="row">{item.label}</th>
                    <td>{displayValues(item.client)}</td>
                    <td>{displayValues(item.server)}</td>
                    <td className={
                      common === null
                        ? "fi-muted"
                        : common.length === 0
                          ? "fi-warning"
                          : "fi-success"
                    }>
                      {displayValues(common)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="fi-muted">
          Capability overlap alone does not establish
          successful negotiation.
        </p>
      </section>

      <section className="fi-panel">
        <h2>Failed Handshake Timeline</h2>

        <div className="fi-timeline">
          {scenario.messages.map((message, index) => (
            <details
              key={`${message.id}-${index}`}
              className={
                message.name === "Alert"
                  ? "fi-message fi-message-alert"
                  : "fi-message"
              }
            >
              <summary>
                <span className="fi-message-number">
                  {index + 1}
                </span>
                <span>
                  {message.sender} → {message.receiver}
                </span>
                <strong>{message.name}</strong>
                <span className="fi-tag">
                  {message.protection}
                </span>
              </summary>

              <p>{message.summary}</p>
              <p>{message.explanation}</p>

              <dl className="fi-properties">
                {message.fields.map((field, fieldIndex) => (
                  <div
                    className="fi-field"
                    key={`${field.name}-${fieldIndex}`}
                  >
                    <dt>{field.name}</dt>
                    <dd>{field.value}</dd>
                  </div>
                ))}
              </dl>

              <p className="fi-muted">
                {message.rfcReference}
              </p>
            </details>
          ))}
        </div>
      </section>

      <section className="fi-panel">
        <h2>Diagnostic Findings</h2>

        {result.rootCauses.length === 0 && (
          <p>No root cause findings were generated.</p>
        )}

        {result.rootCauses.map(cause => (
          <details
            className="fi-finding"
            key={cause.id}
            open={cause.id === result.primaryRootCauseId
              ? true
              : undefined}
          >
            <summary>
              <strong>{cause.title}</strong>
              <span className="fi-tag">
                {formatLabel(cause.status)}
              </span>
            </summary>

            <p>{cause.description}</p>

            <dl className="fi-properties">
              <dt>Confidence</dt>
              <dd>{cause.confidence}</dd>
              <dt>Severity</dt>
              <dd>{cause.severity}</dd>
              <dt>Stage</dt>
              <dd>{formatLabel(cause.stage)}</dd>
            </dl>

            <h3>Diagnostic evidence</h3>

            {cause.evidence.map((evidence, index) => (
              <div
                className="fi-evidence"
                key={`${evidence.id}-${index}`}
              >
                <span className={
                  evidence.status === "SUPPORTS"
                    ? "fi-success"
                    : evidence.status === "CONTRADICTS"
                      ? "fi-danger"
                      : "fi-warning"
                }>
                  {evidence.status}
                </span>

                <p>{evidence.description}</p>

                <dl className="fi-properties">
                  <dt>Source</dt>
                  <dd>{formatLabel(evidence.source)}</dd>
                  <dt>Expected</dt>
                  <dd>
                    {evidence.expectedValue ?? "Unknown"}
                  </dd>
                  <dt>Reported</dt>
                  <dd>
                    {evidence.reportedValue ?? "Unknown"}
                  </dd>
                </dl>
              </div>
            ))}

            <div className="fi-references">
              {cause.references.map((reference, index) => (
                <a
                  key={`${reference.url}-${index}`}
                  href={reference.url}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {reference.title}
                </a>
              ))}
            </div>
          </details>
        ))}
      </section>

      <section className="fi-panel">
        <h2>Remediation Intelligence</h2>

        {result.remediations.length === 0 && (
          <p>
            No corrective recommendation is available
            from the supplied evidence.
          </p>
        )}

        {result.remediations.map(remediation => (
          <article
            className="fi-remediation"
            key={remediation.id}
          >
            <div className="fi-remediation-heading">
              <h3>{remediation.title}</h3>
              <span className="fi-tag">
                {remediation.priority}
              </span>
            </div>

            <p>
              Target: {formatLabel(remediation.target)}
            </p>

            <p>{remediation.description}</p>

            <h4>Validation steps</h4>
            <ol>
              {remediation.validationSteps.map(
                (step, index) => (
                  <li key={index}>{step}</li>
                )
              )}
            </ol>

            <h4>Security considerations</h4>
            <ul className="fi-security">
              {remediation.securityConsiderations.map(
                (item, index) => (
                  <li key={index}>{item}</li>
                )
              )}
            </ul>

            <div className="fi-references">
              {remediation.references.map(
                (reference, index) => (
                  <a
                    key={`${reference.url}-${index}`}
                    href={reference.url}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {reference.title}
                  </a>
                )
              )}
            </div>
          </article>
        ))}
      </section>

      <section className="fi-panel">
        <h2>Assessment Limitations</h2>
        <ul>
          {result.limitations.map((item, index) => (
            <li key={index}>{item}</li>
          ))}
        </ul>
      </section>

      <footer className="fi-footer">
        Metadata-only simulation. No live TLS connections
        or persistent session storage. Recommendations
        require independent validation before deployment.
      </footer>
    </main>
  );
}
