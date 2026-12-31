
import { useMemo, useState } from "react";

import {
  certificateScenarios,
  defaultCertificateScenario,
} from "../data/certificateScenarios";

import {
  assessCertificate,
} from "../services/certificateIntelligenceEngine";

import type {
  CertificateStatus,
  CertificateFindingCategory,
} from "../types/certificate";

import "./CertificateIntelligence.css";


type StatusFilter = "ALL" | CertificateStatus;

type CategoryFilter =
  "ALL" | CertificateFindingCategory;


const statusFilters: StatusFilter[] = [
  "ALL",
  "PASS",
  "WARNING",
  "FAIL",
  "UNKNOWN",
  "NOT_APPLICABLE",
];


const categoryFilters: CategoryFilter[] = [
  "ALL",
  "VALIDITY",
  "IDENTITY",
  "PUBLIC_KEY",
  "SIGNATURE",
  "KEY_USAGE",
  "EXTENDED_KEY_USAGE",
  "BASIC_CONSTRAINTS",
  "CHAIN",
  "TRUST",
  "REVOCATION",
  "PQC",
];


function formatLabel(value: string): string {

  return value.replace(/_/g, " ");

}


function formatDate(value: string): string {

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return "Unavailable";
  }

  return date.toISOString();

}


function StatusLabel(
  { status }: { status: string }
) {

  return (

    <span
      className={
        `ci-status ci-status-${status.toLowerCase()}`
      }
    >

      {formatLabel(status)}

    </span>

  );

}


export default function CertificateIntelligence() {


  // ========================================
  // Dashboard state
  // ========================================

  const [scenarioId, setScenarioId] =
    useState(defaultCertificateScenario.id);

  const [warningDays, setWarningDays] =
    useState(30);

  const [statusFilter, setStatusFilter] =
    useState<StatusFilter>("ALL");

  const [categoryFilter, setCategoryFilter] =
    useState<CategoryFilter>("ALL");


  // ========================================
  // Resolve selected scenario
  // ========================================

  const scenario =

    certificateScenarios.find(
      item => item.id === scenarioId
    ) ?? defaultCertificateScenario;


  // ========================================
  // Execute unified assessment
  // ========================================

  const result = useMemo(

    () => assessCertificate(
      scenario,
      warningDays
    ),

    [scenario, warningDays]

  );


  // ========================================
  // Summary metrics
  // ========================================

  const metrics = [

    {
      label: "Total Findings",
      value: result.summary.totalFindings,
      tone: "total",
    },

    {
      label: "Passed",
      value: result.summary.passed,
      tone: "pass",
    },

    {
      label: "Warnings",
      value: result.summary.warnings,
      tone: "warning",
    },

    {
      label: "Failed",
      value: result.summary.failed,
      tone: "fail",
    },

    {
      label: "Unknown",
      value: result.summary.unknown,
      tone: "unknown",
    },

    {
      label: "Not Applicable",
      value: result.summary.notApplicable,
      tone: "unknown",
    },

  ];


  // ========================================
  // Filter findings
  // ========================================

  const visibleFindings = result.findings.filter(

    finding => {

      const matchesStatus =
        statusFilter === "ALL" ||
        finding.status === statusFilter;

      const matchesCategory =
        categoryFilter === "ALL" ||
        finding.category === categoryFilter;

      return matchesStatus && matchesCategory;

    }

  );


  // ========================================
  // PQC assessment components
  // ========================================

  const pqcComponents = [

    {
      label: "Leaf Public Key",
      value: result.pqc.leafPublicKey,
    },

    {
      label: "Certificate Signature",
      value: result.pqc.leafSignature,
    },

    {
      label: "Chain Authentication",
      value: result.pqc.chainAuthentication,
    },

    {
      label: "Handshake Authentication",
      value: result.pqc.handshakeAuthentication,
    },

  ];


  function changeScenario(id: string) {

    setScenarioId(id);

    setStatusFilter("ALL");

    setCategoryFilter("ALL");

  }


  return (

    <main className="ci-page">


      {/* Page header */}

      <header className="ci-header">

        <div>

          <div className="ci-eyebrow">
            TLS SECURITY INTELLIGENCE
          </div>

          <h1>Certificate Intelligence</h1>

          <p>
            Analyze certificate validity, service
            identity, cryptographic algorithms,
            trust metadata and post-quantum
            authentication readiness.
          </p>

        </div>

        <div className="ci-overall">

          <span>Overall Assessment</span>

          <StatusLabel
            status={result.overallStatus}
          />

        </div>

      </header>


      {/* Simulation notice */}

      <div className="ci-notice">

        <strong>Simulation Mode</strong>

        <p>
          This dashboard evaluates simulated
          certificate metadata. It does not
          perform live certificate validation
          or establish actual certificate trust.
        </p>

      </div>


      {/* Scenario controls */}

      <section className="ci-panel">

        <h2>Certificate Scenario</h2>

        <div className="ci-controls">

          <label className="ci-control">

            <span>Assessment Scenario</span>

            <select
              value={scenarioId}
              onChange={event =>
                changeScenario(event.target.value)
              }
            >

              {certificateScenarios.map(item => (

                <option
                  key={item.id}
                  value={item.id}
                >

                  {item.title}

                </option>

              ))}

            </select>

          </label>

          <label className="ci-control">

            <span>Expiration Warning Threshold</span>

            <select
              value={warningDays}
              onChange={event =>
                setWarningDays(
                  Number(event.target.value)
                )
              }
            >

              {[7, 14, 30, 60, 90].map(days => (

                <option key={days} value={days}>

                  {days} days

                </option>

              ))}

            </select>

          </label>

        </div>

        <p className="ci-description">

          {scenario.description}

        </p>

        <div className="ci-meta-grid">

          <div>

            <span>Source</span>

            <strong>{result.source}</strong>

          </div>

          <div>

            <span>Certificate Purpose</span>

            <strong>

              {formatLabel(scenario.purpose)}

            </strong>

          </div>

          <div>

            <span>Assessment Time (UTC)</span>

            <strong>

              {formatDate(result.assessmentTime)}

            </strong>

          </div>

        </div>

      </section>


      {/* Summary metrics */}

      <section
        className="ci-summary"
        aria-label="Assessment summary"
      >

        {metrics.map(metric => (

          <div
            className="ci-metric"
            key={metric.label}
          >

            <span>{metric.label}</span>

            <strong
              className={`ci-tone-${metric.tone}`}
            >

              {metric.value}

            </strong>

          </div>

        ))}

      </section>


      {/* Certificate chain */}

      <section className="ci-panel">

        <div className="ci-section-heading">

          <h2>Certificate Chain</h2>

          <span>

            {scenario.chain.length} certificates

          </span>

        </div>

        <div
          className="ci-chain"
          key={scenario.id}
        >

          {scenario.chain.map(
            (certificate, index) => {

              const validity =
                result.validity.find(

                  item =>
                    item.certificateId ===
                    certificate.id

                );

              return (

                <div
                  className="ci-chain-node"
                  key={`${certificate.id}-${index}`}
                >

                  <details
                    className="ci-certificate"
                  >

                    <summary>

                      <div
                        className="ci-cert-heading"
                      >

                        <span
                          className="ci-cert-role"
                        >

                          {certificate.role}

                        </span>

                        <strong>

                          {certificate.subject.commonName
                            ?? "Unknown subject"}

                        </strong>

                        <span
                          className="ci-muted"
                        >

                          {certificate.publicKey.algorithm}

                          {certificate.publicKey.sizeBits
                            !== null
                            ? ` · ${certificate.publicKey.sizeBits} bits`
                            : ""}

                        </span>

                      </div>

                      <div
                        className="ci-cert-validity"
                      >

                        <StatusLabel
                          status={
                            validity?.status
                            ?? "UNKNOWN"
                          }
                        />

                        {validity?.daysRemaining
                          != null && (

                          <span>

                            {validity.daysRemaining >= 0

                              ? `${validity.daysRemaining} days remaining`

                              : `${Math.abs(validity.daysRemaining)} days past expiration`}

                          </span>

                        )}

                      </div>

                    </summary>


                    {/* Expanded certificate metadata */}

                    <div
                      className="ci-cert-details"
                    >

                      <dl className="ci-detail-grid">

                        <div>

                          <dt>Subject</dt>

                          <dd>

                            {certificate.subject.distinguishedName}

                          </dd>

                        </div>

                        <div>

                          <dt>Issuer</dt>

                          <dd>

                            {certificate.issuer.distinguishedName}

                          </dd>

                        </div>

                        <div>

                          <dt>Serial Number</dt>

                          <dd>

                            {certificate.serialNumber
                              ?? "Unavailable"}

                          </dd>

                        </div>

                        <div>

                          <dt>X.509 Version</dt>

                          <dd>

                            {certificate.version}

                          </dd>

                        </div>

                        <div>

                          <dt>Valid From (UTC)</dt>

                          <dd>

                            {formatDate(
                              certificate.validity.notBefore
                            )}

                          </dd>

                        </div>

                        <div>

                          <dt>Valid Until (UTC)</dt>

                          <dd>

                            {formatDate(
                              certificate.validity.notAfter
                            )}

                          </dd>

                        </div>

                        <div>

                          <dt>Public Key Algorithm</dt>

                          <dd>

                            {certificate.publicKey.algorithm}

                          </dd>

                        </div>

                        <div>

                          <dt>Curve / Parameter Set</dt>

                          <dd>

                            {certificate.publicKey.curve
                              ?? certificate.publicKey.parameterSet
                              ?? "Not reported"}

                          </dd>

                        </div>

                        <div>

                          <dt>Certificate Signature</dt>

                          <dd>

                            {certificate.signatureAlgorithm}

                          </dd>

                        </div>

                        <div>

                          <dt>Key Usage</dt>

                          <dd>

                            {certificate.keyUsage
                              ?.join(", ")
                              || "Not reported"}

                          </dd>

                        </div>

                        <div>

                          <dt>Extended Key Usage</dt>

                          <dd>

                            {certificate.extendedKeyUsage
                              ?.join(", ")
                              || "Not reported"}

                          </dd>

                        </div>

                        <div>

                          <dt>Basic Constraints</dt>

                          <dd>

                            {certificate.basicConstraints

                              ? `CA: ${certificate.basicConstraints.isCA}`

                              : "Not reported"}

                          </dd>

                        </div>

                        <div>

                          <dt>Path Length</dt>

                          <dd>

                            {certificate.basicConstraints
                              ?.pathLength
                              ?? "Not specified"}

                          </dd>

                        </div>

                        <div>

                          <dt>Reported Revocation</dt>

                          <dd>

                            <StatusLabel
                              status={
                                certificate.revocationStatus
                              }
                            />

                          </dd>

                        </div>

                      </dl>


                      {/* SAN entries */}

                      <h3>
                        Subject Alternative Names
                      </h3>

                      {certificate.subjectAlternativeNames
                        .length > 0 ? (

                        <div className="ci-san-list">

                          {certificate.subjectAlternativeNames
                            .map((san, sanIndex) => (

                              <span
                                key={`${san.type}-${sanIndex}`}
                              >

                                {san.type}: {san.value}

                              </span>

                            ))}

                        </div>

                      ) : (

                        <p className="ci-muted">

                          No SAN entries reported.

                        </p>

                      )}

                    </div>

                  </details>

                  {index < scenario.chain.length - 1
                    && (

                    <div
                      className="ci-chain-connector"
                      aria-hidden="true"
                    >

                      ↓

                    </div>

                  )}

                </div>

              );

            }
          )}

          {scenario.chain.length === 0 && (

            <p>No certificate metadata available.</p>

          )}

        </div>

      </section>


      {/* Identity and trust */}

      <section className="ci-panel">

        <h2>Identity and Trust Intelligence</h2>

        <div className="ci-two-columns">

          <article className="ci-subpanel">

            <h3>Hostname Assessment</h3>

            <StatusLabel
              status={result.hostname.status}
            />

            <dl className="ci-detail-grid">

              <div>

                <dt>Expected Hostname</dt>

                <dd>

                  {result.hostname.hostname
                    ?? "Not applicable"}

                </dd>

              </div>

              <div>

                <dt>Matched SAN</dt>

                <dd>

                  {result.hostname.matchedSAN
                    ?? "None"}

                </dd>

              </div>

            </dl>

            <p>{result.hostname.description}</p>

          </article>

          <article className="ci-subpanel">

            <h3>Reported Certificate Trust</h3>

            <StatusLabel
              status={result.trustStatus}
            />

            <p>

              {result.findings.find(
                finding =>
                  finding.id === "certificate-trust"
              )?.description
                ?? "Trust information unavailable."}

            </p>

            <p className="ci-muted">

              Trust is separate from certificate
              expiration, hostname matching and
              algorithm policy compliance.

            </p>

          </article>

        </div>

      </section>


      {/* PQC readiness */}

      <section className="ci-panel">

        <h2>Post-Quantum Authentication Readiness</h2>

        <p className="ci-description">

          Certificate authentication is assessed
          independently from TLS key establishment.

        </p>

        <div className="ci-pqc-grid">

          {pqcComponents.map(component => (

            <article
              className="ci-subpanel"
              key={component.label}
            >

              <h3>{component.label}</h3>

              <StatusLabel
                status={component.value}
              />

            </article>

          ))}

        </div>

        <div className="ci-notice">

          <p>{result.pqc.description}</p>

          <strong>Recommendation</strong>

          <p>{result.pqc.recommendation}</p>

        </div>

      </section>


      {/* Detailed findings */}

      <section className="ci-panel">

        <div className="ci-section-heading">

          <h2>Detailed Security Findings</h2>

          <span>

            {visibleFindings.length} of
            {" "}{result.findings.length} findings

          </span>

        </div>

        <div
          className="ci-filter-buttons"
          aria-label="Filter findings by status"
        >

          {statusFilters.map(filter => (

            <button

              key={filter}

              type="button"

              aria-pressed={
                statusFilter === filter
              }

              className={
                statusFilter === filter
                  ? "ci-filter-active"
                  : ""
              }

              onClick={() =>
                setStatusFilter(filter)
              }

            >

              {formatLabel(filter)}

            </button>

          ))}

        </div>

        <label className="ci-control ci-category-filter">

          <span>Finding Category</span>

          <select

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

        </label>

        <div
          className="ci-findings"
          key={scenario.id}
        >

          {visibleFindings.map(finding => {

            const certificate =
              scenario.chain.find(

                item =>
                  item.id === finding.certificateId

              );

            return (

              <details
                className="ci-finding"
                key={finding.id}
              >

                <summary>

                  <div className="ci-finding-title">

                    <strong>

                      {finding.title}

                    </strong>

                    <span className="ci-muted">

                      {formatLabel(finding.category)}

                      {certificate

                        ? ` · ${certificate.subject.commonName ?? certificate.id}`

                        : ""}

                    </span>

                  </div>

                  <StatusLabel
                    status={finding.status}
                  />

                </summary>

                <div className="ci-finding-body">

                  <dl className="ci-detail-grid">

                    <div>

                      <dt>Severity</dt>

                      <dd>{finding.severity}</dd>

                    </div>

                    <div>

                      <dt>Observed Value</dt>

                      <dd>

                        {finding.observedValue
                          ?? "Unavailable"}

                      </dd>

                    </div>

                  </dl>

                  <h3>Assessment</h3>

                  <p>{finding.description}</p>

                  <h3>Recommendation</h3>

                  <p>{finding.recommendation}</p>

                  <h3>Technical References</h3>

                  <div className="ci-references">

                    {finding.references.map(reference => (

                      <a

                        key={reference.url}

                        href={reference.url}

                        target="_blank"

                        rel="noopener noreferrer"

                      >

                        {reference.title}

                      </a>

                    ))}

                  </div>

                </div>

              </details>

            );

          })}

          {visibleFindings.length === 0 && (

            <div className="ci-empty">

              <p>

                No findings match the selected
                filters.

              </p>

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

        </div>

      </section>


      {/* Privacy footer */}

      <footer className="ci-footer">

        <strong>Privacy by Design</strong>

        <p>

          This dashboard processes simulated public
          certificate metadata in browser memory.
          It does not initiate TLS connections,
          generate certificates or persist
          assessment results.

        </p>

      </footer>

    </main>

  );

}
