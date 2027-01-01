import { useState } from "react";

export default function PublicDemo() {
  const [hybrid, setHybrid] = useState(true);
  const group = hybrid ? "X25519MLKEM768" : "X25519";
  return <section className="tour" aria-label="Key exchange simulation">
    <div>
      <strong>INTERACTIVE DEMO  /  TLS 1.3</strong>
      <h1>Change the key exchange.<br/>Keep ECDSA.</h1>
      <p>Switch modes to see how the same server can use ECDSA for authentication with either classical or hybrid key exchange.</p>
      <div role="group" aria-label="Simulated key exchange">
        <button type="button" aria-pressed={!hybrid} onClick={() => setHybrid(false)}>Classical</button>
        <button type="button" aria-pressed={hybrid} onClick={() => setHybrid(true)}>Hybrid PQC</button>
      </div>
    </div>
    <div className="tour-result" aria-live="polite" aria-atomic="true">
      <svg viewBox="0 0 460 140" aria-hidden="true">
        <g strokeWidth="2" fill="none">
          <path d={hybrid ? "M45 70C120 70 100 32 180 32H280C360 32 340 70 415 70" : "M45 70H415"} stroke="#67e8f9"/>
          {hybrid && <path d="M45 70C120 70 100 108 180 108H280C360 108 340 70 415 70" stroke="#c4a1fa"/>}
        </g>
        <g textAnchor="middle" fontSize="16" fontFamily="monospace">
          <g transform={hybrid ? "translate(0 32)" : "translate(0 70)"}>
            <rect x="156" y="-20" width="148" height="40" rx="20" stroke="#2892ab" fill="#113343"/>
            <text x="230" y="6" fill="#67e8f9">X25519</text>
          </g>
          {hybrid && <g><rect x="156" y="88" width="148" height="40" rx="20" stroke="#9773cf" fill="#2c2442"/>
            <text x="230" y="114" fill="#dac1fc">ML-KEM-768</text></g>}
          {[45,415].map((x,i) => <g key={x}><circle cx={x} cy="70" r="6" fill="#67e8f9"/>
            <text x={x} y="100" fill="#c4d6ed">{i ? "Server" : "Client"}</text></g>)}
        </g>
      </svg>
      <div>Negotiated group <code>{group}</code></div>
      <div>Server signature <code>ECDSA P-256</code></div>
      <p>{hybrid ? "X25519 and ML-KEM-768 both contribute to the shared secret. The server still uses a classical signature." : "X25519 establishes the shared secret. This example uses classical cryptography for both steps."}</p>
    </div>
  </section>;
}
