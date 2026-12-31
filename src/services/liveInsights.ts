import { containerMode } from "./liveCertificates";
import { LabError } from "./liveTls";
import { explainExchange, type Verified } from "./liveTlsGuide";

export function insights(report: Verified) {
  const info = explainExchange(report);
  const [cipher, hash] = ({
    TLS_AES_128_GCM_SHA256: ["AES-128-GCM", "SHA-256"],
    TLS_AES_256_GCM_SHA384: ["AES-256-GCM", "SHA-384"],
    TLS_CHACHA20_POLY1305_SHA256: ["ChaCha20-Poly1305", "SHA-256"],
  } as Record<string, string[]>)[report.cipher] ?? ["Unclassified", "Unclassified"];
  return {
    ...info, cipher, hash,
    exchangeNote: info.hybrid
      ? "The server negotiated the requested hybrid group on this connection. Record this separately from the authentication algorithm."
      : "This run requested classical key exchange. A successful X25519 handshake leaves hybrid support unknown.",
    next: info.signatureType === "Classical"
      ? "Track migration of the server signing key and its certificate chain separately from key exchange."
      : "Confirm the signing algorithm before classifying server authentication.",
  };
}

export function diagnose(error: unknown, aborted: boolean) {
  const code = aborted ? "CLIENT_TIMEOUT" : error instanceof LabError ? error.code : "EVIDENCE";
  const actions: Record<string, [string, string]> = {
    PUBLIC_DNS_REQUIRED: ["Public DNS required", "Check the hostname. DNS must return only public addresses. No connection was attempted."],
    ANCHOR_UNAVAILABLE: ["Local trust check failed", containerMode ? "Check the container CA bundle and rebuild the image." : "Run backend/.venv/bin/python scripts/trust/check_anchors.py and check the selected root. No alternative root was tried."],
    CERTIFICATE_VERIFICATION_FAILED: ["Certificate verification failed", "Confirm the hostname, system time, intermediate certificates and approved root. The exact cause was not reported. Keep verification enabled."],
    INVALID_HTTPS_ORIGIN: ["URL validation", "Use only an HTTPS hostname on port 443. Remove paths, credentials and queries."],
    ORIGIN_NOT_AUTHORIZED: ["Origin policy", "The request stopped before DNS. Check the exact authorized origin or restore the demo."],
    LIVE_DISABLED: ["Preview only", "Stop the launcher and run python3 scripts/lab.py --live to enable authorized handshakes."],
    API_UNAVAILABLE: ["Local service", containerMode ? "Run docker compose ps and check the local port mapping." : "Check both launcher processes and ports 5173 and 8011. Try Preview before connecting."],
    LOCAL_ONLY: ["Local access", containerMode ? "Open http://127.0.0.1:8080/ directly." : "Use the loopback URL printed by the launcher."],
    BUSY: ["API busy", "Wait for the previous request to finish before running another handshake."],
    CLIENT_TIMEOUT: ["Local timeout", "The browser stopped waiting. Check the launcher output before retrying."],
    HANDSHAKE_TIMEOUT: ["Handshake timeout", "Check connectivity. The timeout does not establish which TLS groups the site supports."],
    HANDSHAKE_NOT_CONFIRMED: ["Handshake unconfirmed", "Check the local trust setup and selected group. The API did not identify a specific cause."],
    EVIDENCE: ["Result rejected", "Check that the frontend and backend versions match. No verified result was accepted."],
  };
  const [title, action] = Object.hasOwn(actions, code) ? actions[code] : actions.EVIDENCE;
  return { title, action, message: aborted ? "The local API timed out." :
    error instanceof Error ? error.message : "Unable to complete the request." };
}
