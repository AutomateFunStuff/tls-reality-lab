import { useState } from "react";

import type {
  HandshakeScenario,
} from "../types/handshake";

import {
  summarizeHandshake,
} from "../services/handshakeSummaryEngine";

import "./HandshakeExplorer.css";

interface HandshakeExplorerProps {
  scenario: HandshakeScenario;
  scenarios: HandshakeScenario[];
  onScenarioChange: (id: string) => void;
}

export default function HandshakeExplorer({
  scenario,
  scenarios,
  onScenarioChange,
}: HandshakeExplorerProps) {

  const [selectedId, setSelectedId] =
    useState(scenario.messages[0].id);

  const selectedMessage =
    scenario.messages.find(
      message => message.id === selectedId
    ) ?? scenario.messages[0];

  const summary = summarizeHandshake(scenario);

  const summaryCards = [
    {
      label: "Protocol",
      value: summary.protocol,
    },
    {
      label: "Key Exchange",
      value: summary.keyExchangeGroup,
    },
    {
      label: "Encryption",
      value: summary.encryption,
    },
    {
      label: "Server Certificate Key",
      value: summary.serverAuthentication,
    },
    {
      label: "Client Certificate Key",
      value: summary.clientAuthentication,
    },
    {
      label: "Cipher Suite Hash",
      value: summary.hashAlgorithm,
    },
    {
      label: "Application Protocol",
      value: summary.applicationProtocol,
    },
    {
      label: "Estimated Handshake RTT",
      value: `${summary.estimatedRoundTrips} RTT`,
    },
  ];

  const plaintextPercentage =
    summary.totalMessages > 0
      ? summary.plaintextMessages /
        summary.totalMessages * 100
      : 0;

  const encryptedPercentage =
    summary.totalMessages > 0
      ? summary.encryptedMessages /
        summary.totalMessages * 100
      : 0;

  const reference = selectedMessage.rfcReference;

  const rfcNumber =
    reference.match(/RFC\s*(\d+)/i)?.[1];

  const sectionNumber =
    reference.match(
      /(?:Section|§)\s*(\d+(?:\.\d+)*)/i
    )?.[1];

  const referenceUrl =
    /^https:\/\/www\.rfc-editor\.org\//.test(reference)
      ? reference
      : rfcNumber
        ? `https://www.rfc-editor.org/rfc/rfc${rfcNumber}${
            sectionNumber
              ? `#section-${sectionNumber}`
              : ""
          }`
        : `https://www.rfc-editor.org/rfc/rfc${
            scenario.version === "TLS 1.3"
              ? "8446"
              : "5246"
          }`;

  return (
    <main className="tls-lab">

      <header className="lab-header">
        <div>
          <h1>Handshake Explorer</h1>
          <p>
            TLS Protocol and Cryptographic Intelligence
          </p>
        </div>

        <span className="simulation-label">
          SIMULATED
        </span>
      </header>

      <section className="he-scenario-selector">

        <div className="he-selector-content">
          <label htmlFor="handshake-scenario">
            Handshake Scenario
          </label>

          <p>
            Select a simulated handshake to inspect
            protocol behavior and cryptographic metadata.
          </p>
        </div>

        <select
          id="handshake-scenario"
          value={scenario.id}
          onChange={event => {
            setSelectedId(1);
            onScenarioChange(event.target.value);
          }}
        >
          {scenarios.map(item => (
            <option key={item.id} value={item.id}>
              {item.title}
            </option>
          ))}
        </select>

      </section>

      <section className="scenario-header">

        <h2>{scenario.title}</h2>
        <p>{scenario.description}</p>

        <div className="he-scenario-tags">

          <span className="he-tag">
            {summary.protocol}
          </span>

          <span className="he-tag">
            {summary.mutualTLS
              ? "Mutual Authentication"
              : "Server Authentication"}
          </span>

          {summary.helloRetryCount > 0 && (
            <span className="he-tag he-tag-retry">
              HelloRetryRequest
            </span>
          )}

        </div>

      </section>

      <section
        className="crypto-summary"
        aria-label="Cryptographic summary"
      >
        {summaryCards.map(card => (
          <div
            className="summary-card"
            key={card.label}
          >
            <span>{card.label}</span>
            <strong>{card.value}</strong>
          </div>
        ))}
      </section>

      <section className="he-cipher-panel">
        <span>Selected Cipher Suite</span>
        <code>{summary.cipherSuite}</code>
      </section>

      <section className="he-auth-grid">

        <article className="he-auth-card">
          <h3>Server Authentication</h3>

          <span>Certificate Public Key</span>
          <strong>
            {summary.serverAuthentication}
          </strong>

          <span>Authentication Signature</span>
          <code>
            {summary.serverSignatureScheme}
          </code>
        </article>

        <article className="he-auth-card">
          <h3>Client Authentication</h3>

          <span>Certificate Public Key</span>
          <strong>
            {summary.clientAuthentication}
          </strong>

          <span>Authentication Signature</span>
          <code>
            {summary.clientSignatureScheme}
          </code>
        </article>

      </section>

      <section className="he-statistics-panel">

        <h3>Protocol Message Visibility</h3>

        <div className="he-statistics-grid">

          <div>
            <span>Total Messages</span>
            <strong>{summary.totalMessages}</strong>
          </div>

          <div>
            <span>Plaintext</span>
            <strong className="he-plaintext-count">
              {summary.plaintextMessages}
            </strong>
          </div>

          <div>
            <span>Encrypted</span>
            <strong className="he-encrypted-count">
              {summary.encryptedMessages}
            </strong>
          </div>

          <div>
            <span>Retry Requests</span>
            <strong>{summary.helloRetryCount}</strong>
          </div>

        </div>

        <div
          className="he-visibility-bar"
          role="img"
          aria-label={
            `${summary.plaintextMessages} plaintext and ` +
            `${summary.encryptedMessages} encrypted messages`
          }
        >
          <div
            className="he-plaintext-bar"
            style={{
              width: `${plaintextPercentage}%`,
            }}
          />

          <div
            className="he-encrypted-bar"
            style={{
              width: `${encryptedPercentage}%`,
            }}
          />
        </div>

        <p className="muted">
          Counts represent simulated protocol messages,
          including ChangeCipherSpec where applicable,
          not network packets. RTT estimates exclude
          TCP connection establishment.
        </p>

      </section>

      {summary.helloRetryCount > 0 && (
        <section className="he-retry-notice">

          <strong>
            HelloRetryRequest Detected
          </strong>

          <p>
            The server requests another supported
            key exchange group. This simulation
            includes a second ClientHello and one
            additional network round trip.
          </p>

          <p>
            Final selected group:{" "}
            <code>{summary.keyExchangeGroup}</code>
          </p>

        </section>
      )}

      <section className="explorer-layout">

        <aside className="timeline-panel">

          <h2>Handshake Timeline</h2>

          <p className="muted">
            Select a message to inspect its details.
          </p>

          {scenario.messages.map(message => (
            <button
              key={message.id}
              type="button"
              aria-pressed={
                selectedMessage.id === message.id
              }
              className={`timeline-message ${
                selectedMessage.id === message.id
                  ? "active"
                  : ""
              }`}
              onClick={() => setSelectedId(message.id)}
            >

              <div className="message-title">
                {message.id}. {message.name}
              </div>

              <div className="message-direction">
                {message.sender} → {message.receiver}
              </div>

              <span
                className={`protection-label ${
                  message.protection === "ENCRYPTED"
                    ? "encrypted"
                    : "plaintext"
                }`}
              >
                {message.protection}
              </span>

            </button>
          ))}

        </aside>

        <article className="inspector-panel">

          <div className="inspector-header">

            <div>
              <p className="muted">
                MESSAGE {selectedMessage.id} OF{" "}
                {scenario.messages.length}
              </p>

              <h2>{selectedMessage.name}</h2>
            </div>

            <span
              className={`protection-label ${
                selectedMessage.protection === "ENCRYPTED"
                  ? "encrypted"
                  : "plaintext"
              }`}
            >
              {selectedMessage.protection}
            </span>

          </div>

          <div className="direction-box">
            {selectedMessage.sender}
            {" → "}
            {selectedMessage.receiver}
          </div>

          <h3>{selectedMessage.summary}</h3>

          <p className="explanation">
            {selectedMessage.explanation}
          </p>

          {selectedMessage.name === "ChangeCipherSpec" && (
            <p className="he-message-note">
              ChangeCipherSpec is a separate TLS
              protocol message, not a handshake
              message type.
            </p>
          )}

          <h3>Cryptographic Fields</h3>

          <p className="muted">
            Includes protocol fields and educational
            cryptographic context.
          </p>

          <div
            className="crypto-fields"
            key={`${scenario.id}-${selectedMessage.id}`}
          >

            {selectedMessage.fields.map((field, index) => (
              <details
                key={`${field.name}-${index}`}
                className="crypto-field"
              >

                <summary>
                  <span className="field-name">
                    {field.name}
                  </span>

                  <code className="field-value">
                    {field.value}
                  </code>
                </summary>

                <p className="field-explanation">
                  {field.explanation}
                </p>

              </details>
            ))}

          </div>

          <div className="rfc-reference">

            <span>Technical Reference</span>

            <a
              href={referenceUrl}
              target="_blank"
              rel="noopener noreferrer"
            >
              {selectedMessage.rfcReference}
            </a>

          </div>

        </article>

      </section>

      <footer className="privacy-footer">

        <strong>Privacy by Design</strong>

        <p>
          This explorer uses static educational data.
          No live TLS connections, session information,
          private keys or traffic secrets are collected
          or stored by this explorer.
        </p>

        <p>
          Cryptographic metadata and authentication
          outcomes are simulated. This explorer does
          not perform live certificate verification
          or cryptographic operations.
        </p>

      </footer>

    </main>
  );
}
