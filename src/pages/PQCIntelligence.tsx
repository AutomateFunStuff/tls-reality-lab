import { useMemo, useState } from "react";

import {
  getPQCScenarios,
  DEFAULT_PQC_SCENARIO_ID,
} from "../data/pqcScenarios";

import {
  assessDetailedPQC,
} from "../services/pqcAssessmentEngine";

import type {
  PQCFindingStatus,
} from "../types/pqcIntelligence";

import "./PQCIntelligence.css";


// ==========================================
// 1. Scenario Registry
// ==========================================

const scenarios = getPQCScenarios();

type FindingFilter = "ALL" | PQCFindingStatus;


// ==========================================
// 2. Presentation Helpers
// ==========================================

function formatLabel(value: string): string {

  const labels: Record<string, string> = {

    MITIGATED_BY_HYBRID:
      "Conditionally mitigated by hybrid",

    MITIGATED_BY_PQC:
      "Conditionally mitigated by PQC",

    POTENTIAL_EXPOSURE:
      "Potential exposure",

    POST_QUANTUM_READY:
      "Post-quantum ready",

  };

  return labels[value] ??
    value.replaceAll("_", " ");

}

function statusClass(value: string): string {

  switch (value) {

    case "PASS":
    case "HYBRID_READY":
    case "POST_QUANTUM_READY":
    case "MITIGATED_BY_HYBRID":
    case "MITIGATED_BY_PQC":

      return "pqi-success";

    case "WARNING":
    case "CLASSICAL_ONLY":
    case "PARTIALLY_READY":
    case "POTENTIAL_EXPOSURE":
    case "HIGH":

      return "pqi-warning";

    case "FAIL":
    case "CRITICAL":
    case "IMMEDIATE":

      return "pqi-danger";

    default:

      return "pqi-neutral";

  }

}

function displayValue(
  value: string | null | undefined
): string {

  return value?.trim() || "Unknown";

}


// ==========================================
// 3. Reusable Components
// ==========================================

function StatusText({
  value,
}: {
  value: string;
}) {

  return (

    <span className={statusClass(value)}>
      {formatLabel(value)}
    </span>

  );

}

function MetricCard({
  label,
  value,
  description,
}: {
  label: string;
  value: string;
  description?: string;
}) {

  return (

    <article className="pqi-metric">

      <span className="pqi-muted">
        {label}
      </span>

      <strong className={statusClass(value)}>
        {formatLabel(value)}
      </strong>

      {description && (

        <small>{description}</small>

      )}

    </article>

  );

}

function MetadataRow({
  label,
  value,
}: {
  label: string;
  value: string;
}) {

  return (

    <div className="pqi-metadata-row">

      <dt>{label}</dt>

      <dd>{value}</dd>

    </div>

  );

}

function ReferenceLinks({
  references,
}: {
  references: {
    title: string;
    url: string;
    section?: string;
  }[];
}) {

  if (references.length === 0) {
    return null;
  }

  return (

    <div className="pqi-references">

      <h4>Standards references</h4>

      <ul>

        {references.map((reference, index) => (

          <li key={`${reference.url}-${index}`}>

            {reference.url.startsWith("https://") ? (

              <a
                href={reference.url}
                target="_blank"
                rel="noopener noreferrer"
              >

                {reference.title}

                {reference.section &&
                  ` — ${reference.section}`}

              </a>

            ) : (

              <span>{reference.title}</span>

            )}

          </li>

        ))}

      </ul>

    </div>

  );

}


// ==========================================
// 4. Main Dashboard
// ==========================================

export default function PQCIntelligence() {

  const [scenarioId, setScenarioId] =
    useState(DEFAULT_PQC_SCENARIO_ID);

  const [filter, setFilter] =
    useState<FindingFilter>("ALL");

  const scenario =

    scenarios.find(
      item => item.id === scenarioId
    ) ?? scenarios[0];

  const detailed = useMemo(

    () => assessDetailedPQC(scenario),

    [scenario]

  );

  const result = detailed.assessment;

  const negotiation = scenario.negotiation;

  const readiness = result.readiness;

  const summary = result.summary;

  const exposure = result.quantumExposure;

  const filteredFindings =

    result.findings.filter(

      finding =>
        filter === "ALL" ||
        finding.status === filter

    );

  const dimensions = [

    {
      label: "Key establishment",
      value: readiness.keyEstablishment,
    },

    {
      label: "Server handshake authentication",
      value: readiness.serverHandshakeAuthentication,
    },

    {
      label: "Server certificate chain",
      value: readiness.serverCertificateChain,
    },

    {
      label: "Client handshake authentication",
      value: readiness.clientHandshakeAuthentication,
    },

    {
      label: "Client certificate chain",
      value: readiness.clientCertificateChain,
    },

  ];

  const counters: {
    label: string;
    value: number;
    filter: FindingFilter;
  }[] = [

    {
      label: "Total findings",
      value: summary.totalFindings,
      filter: "ALL",
    },

    {
      label: "Passed",
      value: summary.passed,
      filter: "PASS",
    },

    {
      label: "Warnings",
      value: summary.warnings,
      filter: "WARNING",
    },

    {
      label: "Failed",
      value: summary.failed,
      filter: "FAIL",
    },

    {
      label: "Unknown",
      value: summary.unknown,
      filter: "UNKNOWN",
    },

    {
      label: "Not applicable",
      value: summary.notApplicable,
      filter: "NOT_APPLICABLE",
    },

  ];

  return (

    <main className="pqi-page">

      {/* Dashboard Header */}

      <header className="pqi-header">

        <div>

          <div className="pqi-eyebrow">
            TLS REALITY LAB
          </div>

          <h1>PQC Intelligence</h1>

          <p>
            Post-quantum key establishment,
            authentication and certificate readiness.
          </p>

        </div>

        <span className="pqi-mode">
          Simulation Mode
        </span>

      </header>


      {/* Scenario Selector */}

      <section className="pqi-panel">

        <label
          className="pqi-label"
          htmlFor="pqi-scenario"
        >
          Select TLS scenario
        </label>

        <select
          id="pqi-scenario"
          value={scenario.id}
          onChange={event => {

            setScenarioId(event.target.value);

            setFilter("ALL");

          }}
        >

          {scenarios.map(item => (

            <option
              key={item.id}
              value={item.id}
            >
              {item.title}
            </option>

          ))}

        </select>

        <p className="pqi-description">
          {scenario.description}
        </p>

        <p className="pqi-muted">
          This assessment uses simulated metadata.
          It does not establish live endpoint support.
        </p>

      </section>


      {/* Overall Readiness */}

      <section
        className="pqi-overview-grid"
        aria-label="PQC readiness overview"
      >

        <MetricCard
          label="Overall PQC readiness"
          value={result.overallReadiness}
          description="Consolidated metadata assessment"
        />

        <MetricCard
          label="Key establishment"
          value={readiness.keyEstablishment}
          description={displayValue(
            negotiation.selectedGroup
          )}
        />

        <MetricCard
          label="Deployment mode"
          value={result.deploymentMode}
          description="Reported key establishment mode"
        />

        <MetricCard
          label="Migration recommendations"
          value={String(
            summary.totalRecommendations
          )}
          description="Evidence-based advisory actions"
        />

      </section>


      {/* Finding Counters */}

      <section
        className="pqi-counter-grid"
        aria-label="Filter assessment findings"
      >

        {counters.map(counter => (

          <button
            type="button"
            key={counter.filter}
            className={
              `pqi-counter ${
                filter === counter.filter
                  ? "pqi-counter-active"
                  : ""
              }`
            }
            aria-pressed={
              filter === counter.filter
            }
            onClick={() =>
              setFilter(counter.filter)
            }
          >

            <span>{counter.label}</span>

            <strong
              className={statusClass(
                counter.filter
              )}
            >
              {counter.value}
            </strong>

          </button>

        ))}

      </section>


      {/* Negotiation and Readiness */}

      <div className="pqi-two-column">

        <section className="pqi-panel">

          <h2>Negotiation Intelligence</h2>

          <dl className="pqi-metadata">

            <MetadataRow
              label="Protocol"
              value={displayValue(
                negotiation.protocol
              )}
            />

            <MetadataRow
              label="Cipher suite"
              value={displayValue(
                negotiation.cipherSuite
              )}
            />

            <MetadataRow
              label="Selected group"
              value={displayValue(
                negotiation.selectedGroup
              )}
            />

            <MetadataRow
              label="Server signature scheme"
              value={displayValue(
                negotiation.serverSignatureScheme
              )}
            />

            <MetadataRow
              label="Client signature scheme"
              value={
                scenario.clientAuthenticationPolicy
                  === "NOT_REQUESTED"
                  ? "Not applicable"
                  : displayValue(
                      negotiation.clientSignatureScheme
                    )
              }
            />

            <MetadataRow
              label="Client authentication policy"
              value={formatLabel(
                scenario.clientAuthenticationPolicy
              )}
            />

            <MetadataRow
              label="HelloRetryRequest count"
              value={
                negotiation.helloRetryCount === null
                  ? "Unknown"
                  : String(
                      negotiation.helloRetryCount
                    )
              }
            />

            <MetadataRow
              label="Reported handshake completion"
              value={
                negotiation.handshakeCompleted === null
                  ? "Unknown"
                  : negotiation.handshakeCompleted
                    ? "Completed"
                    : "Not completed"
              }
            />

          </dl>

        </section>


        <section className="pqi-panel">

          <h2>Independent Readiness Dimensions</h2>

          <div className="pqi-dimensions">

            {dimensions.map(dimension => (

              <div
                className="pqi-dimension"
                key={dimension.label}
              >

                <span>{dimension.label}</span>

                <StatusText
                  value={dimension.value}
                />

              </div>

            ))}

          </div>

          <p className="pqi-muted">
            Hybrid key establishment does not
            automatically establish post-quantum
            authentication or certificate readiness.
          </p>

        </section>

      </div>


      {/* Quantum Exposure */}

      <section className="pqi-panel">

        <div className="pqi-eyebrow">
          QUANTUM CONFIDENTIALITY
        </div>

        <h2>Harvest Now, Decrypt Later</h2>

        <div className="pqi-exposure-status">

          <StatusText value={exposure.status} />

        </div>

        <p>{exposure.description}</p>

        <p className="pqi-muted">
          Confidence: {formatLabel(exposure.confidence)}
        </p>

        <ReferenceLinks
          references={exposure.references}
        />

      </section>


      {/* Certificate Metadata */}

      <section className="pqi-panel">

        <h2>Certificate Chain Intelligence</h2>

        {([

          {
            label: "Server certificate chain",
            metadata: scenario.serverAuthentication,
          },

          {
            label: "Client certificate chain",
            metadata: scenario.clientAuthentication,
          },

        ]).map(endpoint => (

          <div
            className="pqi-chain"
            key={endpoint.label}
          >

            <h3>{endpoint.label}</h3>

            {endpoint.metadata === null ? (

              <p className="pqi-muted">

                {scenario.clientAuthenticationPolicy
                  === "NOT_REQUESTED"
                  ? "Client authentication not requested."
                  : "Certificate metadata unavailable."}

              </p>

            ) : (

              <>

                <div className="pqi-table-scroll">

                  <table className="pqi-table">

                    <thead>

                      <tr>

                        <th scope="col">Position</th>

                        <th scope="col">Public key</th>

                        <th scope="col">Signature</th>

                        <th scope="col">Issuer key</th>

                        <th scope="col">Trust anchor</th>

                      </tr>

                    </thead>

                    <tbody>

                      {(endpoint.metadata
                        .certificateChain ?? [])
                        .map((certificate, index) => (

                          <tr key={index}>

                            <td>
                              {index === 0
                                ? "Leaf"
                                : `Chain ${index}`}
                            </td>

                            <td>
                              {displayValue(
                                certificate.publicKeyAlgorithm
                              )}
                            </td>

                            <td>
                              {displayValue(
                                certificate.signatureAlgorithm
                              )}
                            </td>

                            <td>
                              {displayValue(
                                certificate.issuerPublicKeyAlgorithm
                              )}
                            </td>

                            <td>
                              {certificate.isTrustAnchor === null
                                ? "Unknown"
                                : certificate.isTrustAnchor
                                  ? "Yes"
                                  : "No"}
                            </td>

                          </tr>

                        ))}

                    </tbody>

                  </table>

                </div>

                {!endpoint.metadata
                  .certificateChain?.length && (

                  <p className="pqi-muted">
                    No certificate chain entries available.
                  </p>

                )}

                <dl className="pqi-metadata">

                  {([

                    [
                      "Reported chain completeness",
                      endpoint.metadata.chainComplete,
                    ],

                    [
                      "Reported trust validation",
                      endpoint.metadata.trustValidated,
                    ],

                    [
                      "Reported identity validation",
                      endpoint.metadata.identityValidated,
                    ],

                  ] as const).map(([label, value]) => (

                    <MetadataRow
                      key={label}
                      label={label}
                      value={
                        value === null
                          ? "Unknown"
                          : value
                            ? "Yes"
                            : "No"
                      }
                    />

                  ))}

                </dl>

              </>

            )}

          </div>

        ))}

      </section>


      {/* Detailed Findings */}

      <section className="pqi-panel">

        <div className="pqi-section-heading">

          <h2>Assessment Findings</h2>

          <div className="pqi-filter">

            <label htmlFor="pqi-filter">
              Status
            </label>

            <select
              id="pqi-filter"
              value={filter}
              onChange={event =>
                setFilter(
                  event.target.value as FindingFilter
                )
              }
            >

              {counters.map(counter => (

                <option
                  key={counter.filter}
                  value={counter.filter}
                >
                  {counter.label}
                </option>

              ))}

            </select>

          </div>

        </div>

        <p
          className="pqi-muted"
          aria-live="polite"
        >

          Showing {filteredFindings.length} of{" "}
          {result.findings.length} findings

        </p>

        <div
          className="pqi-findings"
          key={`${scenario.id}-${filter}`}
        >

          {filteredFindings.length === 0 && (

            <p>No findings match this filter.</p>

          )}

          {filteredFindings.map(finding => (

            <details
              className="pqi-detail"
              key={finding.id}
            >

              <summary>

                <span>{finding.title}</span>

                <StatusText
                  value={finding.status}
                />

              </summary>

              <div className="pqi-detail-content">

                <p>{finding.description}</p>

                <dl className="pqi-metadata">

                  <MetadataRow
                    label="Category"
                    value={formatLabel(
                      finding.category
                    )}
                  />

                  <MetadataRow
                    label="Severity"
                    value={formatLabel(
                      finding.severity
                    )}
                  />

                  <MetadataRow
                    label="Confidence"
                    value={formatLabel(
                      finding.confidence
                    )}
                  />

                </dl>

                {finding.evidence.length > 0 && (

                  <div className="pqi-evidence">

                    <h4>Supporting evidence</h4>

                    {finding.evidence.map(
                      (evidence, index) => (

                        <div
                          className="pqi-evidence-item"
                          key={`${evidence.id}-${index}`}
                        >

                          <strong>
                            {formatLabel(evidence.source)}
                          </strong>

                          <span className="pqi-muted">
                            {formatLabel(evidence.status)}
                          </span>

                          <p>{evidence.description}</p>

                          {evidence.reportedValue !== null && (

                            <p>
                              Reported value:{" "}
                              {evidence.reportedValue}
                            </p>

                          )}

                        </div>

                      )
                    )}

                  </div>

                )}

                <ReferenceLinks
                  references={finding.references}
                />

              </div>

            </details>

          ))}

        </div>

      </section>


      {/* Migration Recommendations */}

      <section className="pqi-panel">

        <h2>Migration Recommendations</h2>

        <p className="pqi-muted">
          Advisory recommendations for the assessed
          TLS endpoint.
        </p>

        {result.recommendations.length === 0 && (

          <p>No recommendations generated.</p>

        )}

        <div
          className="pqi-recommendations"
          key={scenario.id}
        >

          {result.recommendations.map(item => (

            <article
              className="pqi-recommendation"
              key={item.id}
            >

              <div className="pqi-section-heading">

                <h3>{item.title}</h3>

                <StatusText value={item.priority} />

              </div>

              <p>{item.description}</p>

              <p className="pqi-muted">
                Target: {formatLabel(item.target)}
              </p>

              <details className="pqi-detail">

                <summary>
                  Validation and security considerations
                </summary>

                <div className="pqi-detail-content">

                  <h4>Validation steps</h4>

                  <ol>

                    {item.validationSteps.map(
                      (step, index) => (

                        <li key={index}>{step}</li>

                      )
                    )}

                  </ol>

                  <h4>Security considerations</h4>

                  <ul>

                    {item.securityConsiderations.map(
                      (consideration, index) => (

                        <li key={index}>
                          {consideration}
                        </li>

                      )
                    )}

                  </ul>

                  <ReferenceLinks
                    references={item.references}
                  />

                </div>

              </details>

            </article>

          ))}

        </div>

      </section>


      {/* Limitations */}

      <section className="pqi-panel">

        <h2>Assessment Limitations</h2>

        <ul className="pqi-limitations">

          {result.limitations.map(
            (limitation, index) => (

              <li key={index}>{limitation}</li>

            )
          )}

        </ul>

      </section>


      {/* Privacy Footer */}

      <footer className="pqi-footer">

        <strong>Privacy-first assessment</strong>

        <p>
          Simulation metadata only.
          No private keys or session secrets are
          collected, displayed or stored.
          No live network scans are performed
          by this module.
        </p>

      </footer>

    </main>

  );

}
