import { containerMode } from "../services/liveCertificates";
import { explainExchange, type Verified } from "../services/liveTlsGuide";

export function LiveExplanation({ report }: {report: Verified}) {
  const leaf = report.paths?.verified[0];
  const info = explainExchange(report);
  const cipher = report.cipher.startsWith("TLS_CHACHA20") ? "ChaCha20-Poly1305" :
    report.cipher.startsWith("TLS_AES_256") ? "AES-256-GCM" : "AES-128-GCM";
  const hash = report.cipher.endsWith("SHA384") ? "SHA-384" : "SHA-256";
  const steps = [
    ["URL and DNS", "The local API allowed this origin. The client checked the DNS answers and connected to one selected public IP on port 443. It kept the hostname for server selection and identity verification."],
    ["Key exchange", info.exchange + " The selected group was " + report.group + "."],
    ["Encryption", cipher + " protects application records. TLS uses " + hash + " in its key schedule and handshake transcript."],
    ["Server authentication", info.authentication + " Peer signature scheme: " + report.signature + "."],
    ["Certificate trust", (report.paths ? "The server sent " + report.paths.peer.length +
      " certificate(s). " : "") + "OpenSSL verified a path of " + report.count +
      " certificates to " + report.anchor + " and accepted the hostname." +
      (leaf && !leaf.cn && leaf.dns.length ? " The leaf lists DNS names in its Subject Alternative Name extension." : "")],
    ["Limits of the result", "This describes one connection. Revocation, application security, other TLS versions and overall post-quantum readiness remain unassessed."],
  ];
  return <section className="lx-card lx-explain">
    <h2>What happened when you connected?</h2>
    <p className="lx-host"><bdi>{report.hostname}</bdi> completed a TLS 1.3 handshake with {info.hybrid ?
      "hybrid key exchange" : "classical key exchange"}. The certificate and hostname checks passed.</p>
    <ol>{steps.map(([title,body]) => <li key={title}><strong>{title}</strong><p>{body}</p></li>)}</ol>
  </section>;
}

const answers = [
  ...(containerMode ? [
    ["Which URLs work?", "Paste a public HTTPS URL on port 443. Use a DNS name with no embedded credentials. Private addresses and mixed public and private DNS answers are rejected. TLS 1.3 and the selected group must be supported."],
    ["What leaves my computer?", "Only the origin goes to your local container. A live check performs DNS and one TLS connection. No page is requested. The destination can see your connection. Only check services you are authorized to test."],
    ["How is trust selected?", "The container verifies the host and path against its bundled public CA certificates. It does not use the Mac allowlist or private corporate roots. Rebuild or update the image to refresh the bundle."],
  ] : []),
  ["Do the sections contact my site again?", "The live sections share the same result. Comparison requires an explicit second run. API health checks use local preview only. Learning Lab uses simulated examples and keeps the live result separate."],
  ["How do I remove a result?", "Use Clear results or reload this page. Editing the URL or changing modes also clears the evidence. Switching to Learning Lab keeps the result in this browser tab until you return."],
  ...(containerMode ? [] : [
  ["Which URL can I enter?", "Use an HTTPS hostname on port 443 without a path, query, credentials or IP address. The demo is enabled by default. The operator can approve up to 16 additional origins they have permission to test. Each uses a single pinned trust anchor."],
  ["How do I approve my site?", "On the Mac running the lab, edit ~/.tls-reality-lab/authorized-origin.txt. Each line has a lowercase HTTPS origin, a space and the exact root name. Use backend/.venv/bin/python scripts/trust/check_anchors.py to check local roots. Keep the directory at mode 700 and the file at 600. See docs/live-tls-guide.md for setup. Select Preview to check the change."],
  ["Does Preview verify the certificate?", "Preview shows the locally configured root. It does not open the trust bundle or contact the site. Run handshake verifies the server identity and path against that root."],
  ]),
  ["What is the difference between Preview and Run handshake?", "Preview asks the local API to check the URL policy. It does not resolve or contact the site. Run handshake makes one TLS connection from the local backend. It sends no HTTP request to the site."],
  ["Which mode should I try?", "Start with Classical for X25519. Choose Hybrid PQC to request X25519MLKEM768. To compare, use Compare with and run the second handshake. Each result represents a separate connection."],
  ["Why can a site work in my browser but fail here?", "A browser may trust other roots or negotiate different groups. The lab requires TLS 1.3, the selected group and a path to a trusted root. A failure alone does not identify the cause. Check authorization, local API settings and the certificate path."],
  ["How can I have hybrid key exchange and an RSA certificate?", "The key exchange creates a shared secret. The server signature proves possession of the certificate key. They use separate algorithms. A hybrid exchange alone cannot establish post-quantum authentication."],
  ["Why do the two certificate lists differ?", "Server sent shows what arrived over TLS. Verified path shows the chain OpenSSL built with local trust. A root can appear only in the verified path. Cross-signing lets a CA use a certificate issued by another CA."],
  ["What do the certificate fields tell me?", "Basic constraints identify CA status. A path length of zero allows no additional non-self-issued intermediate CAs below that CA. Usage shows only digital signature, certificate signing and CRL signing. Extended usage describes purposes such as TLS server authentication. Critical means a verifier must understand and process the extension."],
  ["Does a short lifetime mean a problem?", "The lab labels certificates issued for seven days or less as short-lived. It flags their final 24 hours separately. For longer certificates it highlights 30 and seven days remaining. These are display thresholds. Check the renewal schedule before drawing conclusions."],
  ["Is this a packet capture? What gets saved?", "The walkthrough illustrates a typical exchange. It does not record packets or timings. Live results stay in page memory until cleared or replaced. Copy SHA-256 writes only that fingerprint to your clipboard. Your local trust and authorization settings are separate."],
];
export function LiveFAQ() {
  return <section className="lx-card lx-faq" id="lx-faq">
    <h2>Frequently asked questions</h2>
    {answers.map(([question, answer]) => <details key={question}>
      <summary>{question}</summary><p>{answer}</p>
    </details>)}
  </section>;
}
