import { LiveExplanation, LiveFAQ } from "../components/LiveExplanation";
import LiveCertificateViewer from "../components/LiveCertificateViewer";
import { useEffect, useRef, useState } from "react";
import { containerMode } from "../services/liveCertificates";
import { pageOrigin, checkTls, groups, isDemoOrigin, origin, type Action, type Mode, type Result } from "../services/liveTls";
import { chainRoles, compareResults, explainExchange, guide, type Verified } from "../services/liveTlsGuide";
import { insights, diagnose } from "../services/liveInsights";
import { expiryNote } from "../services/certificatePolicy";
import "./LiveTLS.css";

function Exchange({ mode, active }: { mode: Mode; active: boolean }) {
  const hybrid = mode === "hybrid";
  return <div className="lx-route" aria-hidden="true">
    <svg viewBox="0 0 440 158" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
      <g stroke="#37556c" fill="#101f33">
        <rect x="12" y="49" width="60" height="60" rx="15"/>
        <rect x="368" y="49" width="60" height="60" rx="15"/>
      </g>
      <rect x="27" y="67" width="30" height="20" rx="3"/><path d="M23 92h38"/>
      <rect x="384" y="65" width="28" height="11" rx="2"/><rect x="384" y="81" width="28" height="11" rx="2"/>
      <path d="M389 70h2m-2 16h2"/>
      <g className={active ? "lx-flow" : ""}>
        <path d={hybrid ? "M72 79C131 79 111 43 168 43H272C329 43 309 79 368 79" : "M72 79H368"}/>
        {hybrid && <path stroke="#c4a5ff" d="M72 79C131 79 111 115 168 115H272C329 115 309 79 368 79"/>}
      </g>
      <g transform={hybrid ? undefined : "translate(0,36)"}>
        <rect x="158" y="26" width="124" height="34" rx="17" fill="#0c3241" stroke="#217088"/>
        <text x="220" y="48">X25519</text>
      </g>
      {hybrid && <g color="#c4a5ff"><rect x="158" y="98" width="124" height="34" rx="17" fill="#282441" stroke="#695492"/>
        <text x="220" y="120">ML-KEM-768</text></g>}
      <g color="#aabbd1"><text x="42" y="132">Client</text><text x="398" y="132">Server</text></g>
    </svg>
  </div>;
}

function Walkthrough({ report }: { report: Verified }) {
  const [index, setIndex] = useState(1);
  const steps = guide(report);
  const step = steps[index];
  return <section className="lx-card lx-guide">
    <div className="lx-title"><h2>TLS 1.3 walkthrough</h2><span>Illustrated sequence</span></div>
    <p>A typical handshake illustrated with your results. Message order and timing were not captured.</p>
    <div className="lx-steps" role="group" aria-label="Handshake steps">
      {steps.map((item, i) => <button key={item.title} type="button" aria-pressed={index === i}
        onClick={() => setIndex(i)}><small>0{i + 1}</small>{item.title}</button>)}
    </div>
    <div className="lx-focus" aria-live="polite">
      <div><strong>{step.from === "Both" ? "Server ⇄ Client" : step.from + " → " + step.to}</strong>
        <p>{step.text}</p></div>
      <div><span>{step.field}</span><code>{step.value}</code></div>
    </div>
  </section>;
}

function Evidence({ report }: { report: Verified }) {
  const info = explainExchange(report);
  return <>
    <LiveExplanation report={report} />
    <div className="lx-results">
      <section className="lx-card"><h3><i aria-hidden="true" />Negotiation</h3>
        <dl><dt>Protocol</dt><dd>TLS 1.3</dd>
          <dt>Key exchange</dt><dd>{report.group}</dd>
          <dt>Cipher suite</dt><dd>{report.cipher}</dd>
          <dt>Peer signature</dt><dd>{report.signature}</dd>
        </dl>
      </section>
      <section className="lx-card"><h3><i aria-hidden="true" />Server identity</h3>
        <dl><dt>Hostname</dt><dd className="lx-good">✓ Verified</dd>
          <dt>Certificate</dt><dd className="lx-good">✓ Verified</dd>
          <dt>Trust anchor</dt><dd>{report.anchor}</dd>
          <dt>Revocation</dt><dd>Not assessed</dd></dl>
        {report.paths ? <p className="lx-context">Verified path · {report.count} certificates</p> :
        <details className="lx-chain">
          <summary>Verified path · {report.count} certificates</summary>
          <ol>{chainRoles(report).map(role => <li key={role}>{role}</li>)}</ol>
          <p>Positions are inferred from the verified length. Only the root name is reported.</p>
        </details>}
      </section>
      <section className="lx-card"><h3><i aria-hidden="true" />Post-quantum status</h3>
        <dl><dt>Key exchange</dt><dd>{info.hybrid ? "Hybrid" : "Classical"}</dd>
          <dt>Authentication</dt><dd>{info.signatureType}</dd>
          <dt>Overall readiness</dt><dd>Not assessed</dd></dl>
        <p className="lx-context">{info.exchange} {info.authentication}</p>
      </section>
    </div>
  </>;
}

function Comparison({ first, second }: { first: Verified; second: Verified }) {
  return <section className="lx-card lx-comparison">
    <h2>Classical vs. hybrid</h2>
    <p>Two separate connections to the same origin. Highlighted values differ.</p>
    <table><thead><tr><th scope="col">Evidence</th><th scope="col">Classical</th>
      <th scope="col">Hybrid PQC</th></tr></thead>
      <tbody>{compareResults(first, second).map(([label, a, b]) =>
        <tr key={label} className={a !== b ? "lx-diff" : ""}>
          <th scope="row">{label}</th><td>{a}</td><td>{b}</td>
        </tr>)}</tbody>
    </table>
  </section>;
}

const views = ["Overview", "Handshake", "Negotiation", "Security", "Certificates", "Comparison", "PQC"] as const;
type View = typeof views[number];

function Report({ report, first, now, compare }: {
  report: Verified; first: Verified | null; now: number; compare: () => void;
}) {
  const [view, setView] = useState<View>(first ? "Comparison" : "Overview");
  const info = insights(report);
  const leaf = report.paths?.verified[0];
  const other = info.hybrid ? "classical" : "hybrid";
  return <div className="lx-report">
    <div className="lx-origin">
      <bdi>{report.hostname}</bdi>
      <span>{report.group} · Received {new Date(now).toISOString().slice(0,19).replace("T"," ")} UTC</span>
    </div>
    <nav aria-label="Live analysis sections">
      {views.map(name => <button type="button" key={name} aria-pressed={view === name}
        onClick={() => setView(name)}>{name}</button>)}
    </nav>
    {view === "Overview" && <Evidence report={report} />}
    {view === "Handshake" && <Walkthrough report={report} />}
    {view === "Certificates" && (report.paths
      ? <LiveCertificateViewer paths={report.paths} now={now} />
      : <section className="lx-card"><h2>Certificate details unavailable</h2>
        <p>The verified path contains {report.count} certificates and ends at {report.anchor}. Individual records were not returned.</p></section>)}
    {view === "Negotiation" && <section className="lx-card lx-findings">
      <h2>Negotiation intelligence</h2>
      <p>The server selected TLS 1.3 and {report.cipher}. The client requested one group, {report.group}, which the server accepted.</p>
      <dl>
        <dt>Shared secret</dt><dd>{info.exchange}</dd>
        <dt>Record protection</dt><dd>{info.cipher} encrypts records and detects tampering.</dd>
        <dt>Handshake hash</dt><dd>{info.hash} is used for the transcript and key schedule.</dd>
        <dt>Peer signature</dt><dd>{report.signature} · {info.authentication}</dd>
      </dl>
      <p>This connection does not reveal the server’s preference order, other supported suites or application protocol.</p>
    </section>}
    {view === "Security" && <section className="lx-card lx-findings">
      <h2>Security intelligence</h2>
      <p>OpenSSL verified the hostname and certificate path at the time of this handshake.</p>
      <dl>
        <dt>Server identity</dt><dd><bdi>{report.hostname}</bdi> · {report.count} certificates to {report.anchor}</dd>
        <dt>Leaf validity</dt><dd>{leaf ? expiryNote(leaf.start, leaf.end, now) + " · Expires " + leaf.end : "Dates unavailable"}</dd>
        <dt>Connection protection</dt><dd>TLS 1.3 · {info.cipher} · {report.group}</dd>
        <dt>Unassessed</dt><dd>Revocation, HTTP content, application vulnerabilities and other TLS versions.</dd>
      </dl>
      <p>Check the certificate renewal schedule and revocation policy separately. A successful handshake cannot establish overall website safety.</p>
    </section>}
    {view === "PQC" && <section className="lx-card lx-findings">
      <h2>Post-quantum intelligence</h2>
      <p>{info.exchangeNote}</p>
      <dl>
        <dt>Key establishment</dt><dd>{report.group} · {info.exchange}</dd>
        <dt>Server authentication</dt><dd>{info.signatureType} · {report.signature}</dd>
        <dt>Overall readiness</dt><dd>Not assessed. A single group and peer signature do not establish organization-wide readiness.</dd>
      </dl>
      <p>{info.next}</p>
    </section>}
    {view === "Comparison" && <>
      {first ? <Comparison first={first} second={report} /> : <section className="lx-card lx-findings">
        <h2>Compare key exchange modes</h2>
        <p>Keep this result and select the other mode. Choose Run handshake to make a separate connection.</p>
        <button type="button" onClick={compare}>Prepare {other} comparison</button>
      </section>}
      <p className="lx-context">Both modes use TLS 1.3. For a simulated comparison of protocol versions, open Learning Lab → Protocol Comparison.</p>
    </>}
  </div>;
}

export default function LiveTLS() {
  const [url, setUrl] = useState(origin);
  const [mode, setMode] = useState<Mode>(containerMode ? "classical" : "hybrid");
  const [pending, setPending] = useState<Action | null>(null);
  const [result, setResult] = useState<Result | null>(null);
  const [first, setFirst] = useState<Verified | null>(null);
  const [failure, setFailure] = useState<ReturnType<typeof diagnose> | null>(null);
  const [received, setReceived] = useState(0);
  const error = failure?.message;
  const current = useRef<AbortController | null>(null);
  useEffect(() => () => { current.current?.abort(); current.current = null; }, []);
  const live = result?.kind === "live" ? result : null;
  function reset() { setFailure(null); setResult(null); setFirst(null); }
  const other = mode === "hybrid" ? "classical" : "hybrid";
  function compare() {
    if (!live || first) return;
    setFirst(live);
    setResult(null);
    setMode(other);
  }
  async function run(action: Action) {
    if (current.current) return;
    const controller = new AbortController();
    current.current = controller;
    const timer = window.setTimeout(() => controller.abort(), 55000);
    setFailure(null);
    setResult(null);
    if (action === "preview") setFirst(null);
    setPending(action);
    try {
      const response = await checkTls(url, action, controller.signal);
      if (current.current === controller) {
        setReceived(Date.now());
        setResult(response);
      }
    } catch (e) {
      if (current.current === controller) setFailure(diagnose(e, controller.signal.aborted));
    } finally {
      clearTimeout(timer);
      if (current.current === controller) { current.current = null; setPending(null); }
    }
  }
  const site = containerMode ? pageOrigin(url) : null;
  const status = pending === "preview" ? "Checking the local policy…" :
    pending ? "Waiting for the TLS handshake…" :
    result?.kind === "preview" ? (containerMode ? "URL accepted. DNS and certificate checks run only when you connect." : "Origin allowed. No DNS lookup or handshake was performed.") :
    live ? "Handshake complete. Hostname and certificate verified." :
    "Preview checks the URL offline. Run sends one TLS handshake.";
  return <main className="lx">
    <div className="lx-intro">
      <div><h1>Live TLS</h1><p>Test a TLS 1.3 connection and inspect the negotiated parameters.</p></div>
      <span>{result?.anchor ?? (containerMode ? "Public CA bundle" : isDemoOrigin(url) ? "ISRG Root X1" : "Preview to see the configured root")} · Port 443</span>
    </div>
    <div className="lx-grid">
      <form className="lx-card" onSubmit={e => { e.preventDefault(); void run("preview"); }}>
        <label htmlFor="lx-url">{containerMode ? "Public HTTPS URL" : "HTTPS origin"}</label>
        <input id="lx-url" type="text" inputMode="url" autoComplete="off" autoCapitalize="none"
          maxLength={2048} spellCheck={false} value={url} disabled={!!pending}
          onChange={e => { reset(); setUrl(e.target.value); }} aria-describedby="lx-scope" />
        <div id="lx-scope">{containerMode ? <>
          {site && <>TLS target <bdi>{site}</bdi>. </>}Only the hostname is tested. Page paths, queries and fragments stay in the browser.
        </> : "Use the demo or an approved HTTPS origin."}{" "} <a href="#lx-faq">Read the FAQ</a>
          {!isDemoOrigin(url) && <button type="button" disabled={!!pending}
            onClick={() => { reset(); setUrl(origin); }}>Restore demo</button>}</div>
        <fieldset disabled={!!pending}><legend>Key exchange</legend>
          <div className="lx-modes">{(["classical", "hybrid"] as const).map(m =>
            <button key={m} type="button" aria-pressed={mode === m} onClick={() => { if (mode !== m) { reset(); setMode(m); } }}>
              {m === "hybrid" ? "Hybrid PQC" : "Classical"}<small>{groups[m]}</small>
            </button>)}</div>
        </fieldset>
        <div className="lx-actions">
          <button type="submit" disabled={!!pending}>Preview</button>
          <button className="lx-run" type="button" disabled={!!pending} onClick={() => void run(mode)}>
            {pending && pending !== "preview" ? "Connecting…" : "Run handshake →"}
          </button>
        </div>
      </form>
      <section className="lx-card lx-diagram">
        <div className="lx-title"><h2>{live ? "Negotiated" : "Requested"} exchange</h2>
          <span>{mode === "hybrid" ? "Hybrid" : "Classical"}</span></div>
        <Exchange mode={mode} active={!!pending && pending !== "preview"} />
        <p role="status" className={error ? "lx-bad" : result ? "lx-good" : ""}>{error || status}</p>
      </section>
    </div>
    <div className="lx-title lx-evidence"><h2>{failure ? "Failure intelligence" : "Handshake evidence"}</h2>
      <div className="lx-tools">
        {live && !first && <button type="button" onClick={compare}>Compare with {other}</button>}
        {(first || result || failure) && <button type="button" disabled={!!pending} onClick={reset}>Clear results</button>}
      </div></div>
    {failure && <section className="lx-card lx-findings" role="alert">
      <h3>{failure.title}</h3><p>{failure.action}</p>
      <p>This attempt produced no verified report. No automatic retry was sent.</p>
    </section>}
    {live ? <Report report={live} first={first} now={received} compare={compare} /> :
      first ? <div className="lx-empty">{first.group} for <bdi>{first.hostname}</bdi> is held in memory for comparison. {pending ?
        "Waiting for the second result." : "Choose Run handshake to compare with " + groups[mode] + "."}</div> :
      !failure && <div className="lx-empty">Run one handshake to explore negotiation, security, certificates and post-quantum evidence. Switching sections reuses that result.</div>}
    <LiveFAQ />
  </main>;
}
