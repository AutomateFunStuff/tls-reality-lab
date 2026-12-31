import { useMemo, useState } from "react";

import type { HandshakeScenario } from "../types/handshake";
import { summarizeHandshake } from "../services/handshakeSummaryEngine";

import {
  assessHandshakeSecurity,
} from "../services/securityAssessmentEngine";

import type {
  AssessmentStatus,
} from "../types/securityAssessment";

import "./SecurityIntelligence.css";

type FindingFilter = "ALL" | AssessmentStatus;

function formatLabel(value: string): string {
  return value.replace(/_/g, " ");
}

interface SecurityIntelligenceProps {
  scenario: HandshakeScenario;
  scenarios: HandshakeScenario[];
  onScenarioChange: (id: string) => void;
}

export default function SecurityIntelligence({
  scenario,
  scenarios,
  onScenarioChange,
}: SecurityIntelligenceProps) {

  const result = useMemo(
    () => assessHandshakeSecurity(scenario),
    [scenario]
  );
  const handshake = useMemo(
    () => summarizeHandshake(scenario),
    [scenario]
  );

  const [filter, setFilter] =
    useState<FindingFilter>("ALL");

  const [expandedIds, setExpandedIds] =
    useState<string[]>([]);

  const { summary, pqc, input } = result;

  const filteredFindings =
    result.findings.filter(
      finding =>
        filter === "ALL" ||
        finding.status === filter
    );

  const filters: {
    id: FindingFilter;
    label: string;
    count: number;
  }[] = [
    {
      id: "ALL",
      label: "All",
      count: summary.totalFindings,
    },
    {
      id: "PASS",
      label: "Pass",
      count: summary.passed,
    },
    {
      id: "WARNING",
      label: "Warning",
      count: summary.warnings,
    },
    {
      id: "FAIL",
      label: "Fail",
      count: summary.failed,
    },
    {
      id: "UNKNOWN",
      label: "Unknown",
      count: summary.unknown,
    },
    {
      id: "NOT_APPLICABLE",
      label: "N/A",
      count: summary.notApplicable,
    },
  ];

  function toggleFinding(id: string) {

    setExpandedIds(previous =>
      previous.includes(id)
        ? previous.filter(value => value !== id)
        : [...previous, id]
    );

  }

  return (

    <main className="si-page">

      <section className="si-header">

        <div>
          <p className="si-eyebrow">
            CRYPTOGRAPHIC INTELLIGENCE
          </p>

          <h1>Security Assessment</h1>

          <p className="si-muted">
            Evaluate TLS security properties,
            algorithm compatibility and
            post-quantum readiness.
          </p>
        </div>

        <span
          className={
            `si-status si-${result.overallStatus.toLowerCase()}`
          }
        >
          {formatLabel(result.overallStatus)}
        </span>

      </section>

      <div className="si-notice">
        SIMULATED HANDSHAKE — Findings describe
        reported metadata, not independently
        verified TLS traffic.
      </div>

      <section className="si-scenario-selector">
        <label htmlFor="security-scenario">Handshake Scenario</label>
        <select
          id="security-scenario"
          value={scenario.id}
          onChange={event => {
            setFilter("ALL");
            setExpandedIds([]);
            onScenarioChange(event.target.value);
          }}
        >
          {scenarios.map(item => (
            <option key={item.id} value={item.id}>{item.title}</option>
          ))}
        </select>
        <p className="si-muted">{scenario.description}</p>
      </section>

      {/* Assessment summary */}

      <section className="si-summary-grid">

        {[
          {
            label: "Total Findings",
            value: summary.totalFindings,
            style: "",
          },
          {
            label: "Passed",
            value: summary.passed,
            style: "si-pass",
          },
          {
            label: "Warnings",
            value: summary.warnings,
            style: "si-warning",
          },
          {
            label: "Failed",
            value: summary.failed,
            style: "si-fail",
          },
          {
            label: "Unknown",
            value: summary.unknown,
            style: "si-unknown",
          },
          {
            label: "Not Applicable",
            value: summary.notApplicable,
            style: "",
          },
        ].map(metric => (

          <article
            className="si-card"
            key={metric.label}
          >
            <span className="si-muted">
              {metric.label}
            </span>

            <strong
              className={
                `si-metric ${metric.style}`
              }
            >
              {metric.value}
            </strong>
          </article>

        ))}

      </section>

      {/* Negotiated metadata */}

      <section className="si-section">

        <h2>Reported TLS Configuration</h2>

        <div className="si-metadata-grid">

          {[
            {
              label: "Protocol",
              value: input.protocol,
            },
            {
              label: "Cipher Suite",
              value: input.cipherSuite,
            },
            {
              label: "Key Establishment",
              value: input.keyExchangeGroup,
            },
            {
              label: "Server Authentication Signature",
              value: input.signatureScheme,
            },
            {
              label: "Server Certificate Key",
              value: handshake.serverAuthentication,
            },
            {
              label: "Client Certificate Key",
              value: handshake.clientAuthentication,
            },
            {
              label: "Client Authentication Signature",
              value: handshake.clientSignatureScheme,
            },
            {
              label: "Application Protocol",
              value: input.alpn,
            },
            {
              label: "Forward Secrecy",
              value: result.forwardSecrecy,
            },
          ].map(metric => (

            <article
              className="si-card"
              key={metric.label}
            >

              <span className="si-muted">
                {metric.label}
              </span>

              <strong className="si-value">
                {metric.value ?? "Unknown"}
              </strong>

            </article>

          ))}

        </div>

      </section>

      {/* PQC readiness */}

      <section className="si-section">

        <h2>Post-Quantum Readiness</h2>

        <div className="si-pqc-grid">

          <article className="si-card">

            <span className="si-muted">
              Key Establishment
            </span>

            <strong className="si-value">
              {formatLabel(pqc.keyEstablishment)}
            </strong>

            <p className="si-muted">
              Quantum resistance of the reported
              key establishment algorithm.
            </p>

          </article>

          <article className="si-card">

            <span className="si-muted">
              Server Authentication
            </span>

            <strong className="si-value">
              {formatLabel(pqc.authentication)}
            </strong>

            <p className="si-muted">
              Signature readiness is independent
              of key establishment readiness.
            </p>

          </article>

          <article className="si-card">

            <span className="si-muted">
              Harvest Now, Decrypt Later
            </span>

            <strong className="si-value">
              {formatLabel(pqc.hndlExposure)}
            </strong>

            <p className="si-muted">
              {pqc.description}
            </p>

          </article>

        </div>

        <div className="si-recommendation">

          <h3>Migration Recommendation</h3>

          <p>{pqc.recommendation}</p>

        </div>

      </section>

      {/* Security findings */}

      <section className="si-section">

        <h2>Detailed Security Findings</h2>

        <div
          className="si-filters"
          aria-label="Filter security findings"
        >

          {filters.map(item => (

            <button
              type="button"
              key={item.id}
              className={
                `si-filter ${
                  filter === item.id
                    ? "si-filter-active"
                    : ""
                }`
              }
              aria-pressed={filter === item.id}
              onClick={() => setFilter(item.id)}
            >
              {item.label} ({item.count})
            </button>

          ))}

        </div>

        <div className="si-findings">

          {filteredFindings.length === 0 && (

            <div
              className="si-card si-empty"
              role="status"
            >
              No findings match this filter.
            </div>

          )}

          {filteredFindings.map(finding => {

            const expanded =
              expandedIds.includes(finding.id);

            return (

              <article
                className="si-finding"
                key={finding.id}
              >

                <button
                  type="button"
                  className="si-finding-button"
                  aria-expanded={expanded}
                  aria-controls={
                    `si-detail-${finding.id}`
                  }
                  onClick={() =>
                    toggleFinding(finding.id)
                  }
                >

                  <div className="si-finding-name">

                    <strong>
                      {finding.title}
                    </strong>

                    <span className="si-muted">
                      {finding.observedValue ??
                        "Metadata unavailable"}
                    </span>

                  </div>

                  <span
                    className={
                      `si-status si-${finding.status.toLowerCase()}`
                    }
                  >
                    {formatLabel(finding.status)}
                  </span>

                  <span
                    className="si-chevron"
                    aria-hidden="true"
                  >
                    {expanded ? "−" : "+"}
                  </span>

                </button>

                {expanded && (

                  <div
                    className="si-finding-detail"
                    id={`si-detail-${finding.id}`}
                  >

                    <div className="si-detail-meta">

                      <span>
                        Severity: {finding.severity}
                      </span>

                      <span>
                        Category:{" "}
                        {formatLabel(finding.category)}
                      </span>

                    </div>

                    <h3>Assessment</h3>

                    <p>{finding.description}</p>

                    <h3>Recommendation</h3>

                    <p>{finding.recommendation}</p>

                    <h3>Technical References</h3>

                    <ul className="si-references">

                      {finding.references.map(
                        reference => (

                          <li key={reference.url}>

                            <a
                              href={reference.url}
                              target="_blank"
                              rel="noopener noreferrer"
                            >
                              {reference.title}
                            </a>

                          </li>

                        )
                      )}

                    </ul>

                  </div>

                )}

              </article>

            );

          })}

        </div>

      </section>

      <footer className="si-footer">

        <strong>Privacy by Design</strong>

        <p>
          This assessment uses simulated algorithm
          metadata only. No cryptographic secret
          generation, extraction, display or
          storage is performed.
        </p>

        <p>
          Findings are advisory and do not
          constitute compliance certification
          or independent connection validation.
        </p>

      </footer>

    </main>

  );

}
