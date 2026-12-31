import { expiryTone, expiryNote } from "../services/certificatePolicy";
import { useState } from "react";
import { algorithm, lifetime, x1Fingerprint, type LiveCertificate, type Paths } from "../services/liveCertificates";

function certificateLabel(item: LiveCertificate) {
  if (item.cn) return item.cn;
  if (item.dns.length) return "DNS SAN · " + item.dns[0];
  if (item.ips.length) return "IP SAN · " + item.ips[0];
  return item.subject ?? item.fp;
}

function CopyFingerprint({ value }: { value: string }) {
  const [status, setStatus] = useState("");
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setStatus("Copied");
    } catch { setStatus("Select the fingerprint above to copy manually."); }
  }
  return <div className="lx-copy">
    <button type="button" onClick={() => void copy()}>Copy SHA-256</button>
    <span role="status">{status}</span>
  </div>;
}

export default function LiveCertificateViewer({ paths, now: received }: {paths: Paths; now?: number}) {
  const [opened] = useState(Date.now);
  const now = received ?? opened;
  const [side, setSide] = useState<keyof Paths>("verified");
  const [position, setPosition] = useState(0);
  const list = paths[side];
  const c = list[position];
  const other = side === "verified" ? paths.peer : paths.verified;
  const linked = other.some(item => item.fp === c.fp);
  // Published issuer and serial at https://letsencrypt.org/certs/gen-y/root-yr-by-x1.txt
  const yr = c.serial === "F24B6D17F9D9AD7CB1C9FEA78782699F" && c.cn === "Root YR"
    && paths.verified.at(-2)?.fp === c.fp && paths.verified.at(-1)?.fp === x1Fingerprint;
  const rows = [
    ["Validity window", expiryNote(c.start, c.end, now)],
    ...(yr ? [["Cross-sign", "Root YR issued by ISRG Root X1"]] : []),
    ["Common name", c.cn], ["Subject", c.subject], ["Issuer", c.issuer],
    ["Serial number (hex)", c.serial], ["Valid from (UTC)", c.start], ["Valid until (UTC)", c.end],
    ["Public key", [algorithm(c.key), c.bits && c.bits + " bits", c.curve].filter(Boolean).join(" · ")],
    ["Estimated strength", c.security ? c.security + " classical security bits (OpenSSL)" : "Not reported"],
    ["Certificate signature", algorithm(c.signature)],
    ...(c.extensions ?? [["Extensions","Unavailable with this API version"]]),
    ["DNS names", c.dns.join(", ") || "None reported"], ["IP addresses", c.ips.join(", ") || "None reported"],
    ["SHA-256 fingerprint", c.fp],
  ];
  return <section className="lx-card lx-certs">
    <div className="lx-title"><h2>Certificate explorer</h2>
      <div role="group" aria-label="Certificate source">
        {(["verified","peer"] as const).map(k => <button key={k} type="button" aria-pressed={side === k}
          onClick={() => { setSide(k); setPosition(0); }}>
          {k === "verified" ? "Verified path" : "Server sent"} · {paths[k].length}
        </button>)}
      </div>
    </div>
    <p>{side === "verified" ? "OpenSSL built this path using the local trust anchor." :
      "Certificates supplied by the server, in the order received. Inclusion alone does not establish trust."}</p>
    <div className="lx-cbody" data-source={side}>
      <div role="group" aria-label="Select a certificate">
        {list.map((item, i) => <button type="button" key={item.fp} aria-pressed={position === i}
          onClick={() => setPosition(i)}>
          <small>{i + 1} · {i === 0 ? "Server certificate" : side === "peer" ? "Server sent" :
            i === list.length - 1 ? "Trust anchor" : "Intermediate CA"}</small>
          <bdi>{certificateLabel(item)}</bdi>
        </button>)}
      </div>
      <div className="lx-cdetail" aria-live="polite">
        <div className="lx-title"><h3>Certificate {position + 1} of {list.length}</h3>
          <span className="lx-expiry" data-tone={expiryTone(c.start, c.end, now)}>{lifetime(c, now)}</span></div>
        <p>{linked ? "Present in both lists" : side === "verified" ?
          "Only in the verified path" : "Only in the server list"} · Lifetime at result receipt</p>
        <dl>{rows.map(([label, value]) => <div key={label}>
          <dt>{label}</dt><dd><bdi>{value ?? "Not reported"}</bdi></dd>
        </div>)}</dl>
        <details className="lx-extension-help">
          <summary>What do these certificate permissions mean?</summary>
          <p><strong>Basic constraints</strong> identify a certificate authority (CA). The path length limits how many non-self-issued intermediate CAs can follow it.</p>
          <p><strong>Key usage (KU)</strong> lists permitted operations. This view checks digital signatures, certificate signing and revocation list signing.</p>
          <p><strong>Extended key usage (EKU)</strong> lists purposes such as authenticating a TLS server. A critical extension must be understood and processed by the verifier.</p>
        </details>
        <CopyFingerprint key={c.fp} value={c.fp} />
      </div>
    </div>
  </section>;
}
