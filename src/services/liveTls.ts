import { containerMode, readPaths, rootPins, webPin } from "./liveCertificates";
export const host = "valid.x1.test-certs.letsencrypt.org";
export const origin = "https://" + host;
export const groups = { classical: "X25519", hybrid: "X25519MLKEM768" } as const;
export type Mode = keyof typeof groups;
export type Action = Mode | "preview";

// Browser syntax check only. Exact authorization belongs to the local API.
export function cleanOrigin(input: string) {
  if (input.length > 270 || !/^[!-~]+$/.test(input) ||
      !/^https:\/\/(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*(?::443)?\/?$/i.test(input)) return null;
  try {
    const value = new URL(input);
    return input.toLowerCase().replace(/\/$/, "").replace(/:443$/, "") === value.origin
      ? value.origin : null;
  } catch { return null; }
}

export function isDemoOrigin(url: string) {
  return [origin, origin + "/", origin + ":443", origin + ":443/"].includes(url.toLowerCase())
    && /^[!-~]+$/.test(url);
}

// Strip the page portion in the browser. Only a validated HTTPS origin leaves the input.
export function pageOrigin(input: string) {
  const value = input.trim();
  if (!value || value.length > 2048 || value.includes("\\") || Array.from(input).some(c => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)) return null;
  const authority = /^https:\/\/([^/?#]+)/i.exec(value)?.[1];
  if (!authority || authority.includes("@")) return null;
  return cleanOrigin("https://" + authority);
}

const invalid = "The response did not match the request. No result was accepted.";
export function decodeResult(raw: unknown, action: Action, expected = origin) {
  if (!raw || typeof raw !== "object") throw new Error(invalid);
  const r = raw as Record<string, unknown>;
  if (typeof r.anchor !== "string") throw new Error(invalid);
  if (containerMode) {
    if (action === "preview" ? r.anchor !== "Web PKI" : !webPin(r.anchor)) throw new Error(invalid);
  } else if (!rootPins.has(r.anchor) || (isDemoOrigin(expected) && r.anchor !== "ISRG Root X1")) {
    throw new Error(invalid);
  }
  if (action === "preview") {
    if (r.origin !== expected || r.mode !== "preview" || r.authorization !== "ALLOWED" ||
        r.dns_performed !== false || r.handshake_performed !== false) throw new Error(invalid);
    return { kind: "preview", anchor: r.anchor } as const;
  }
  const group = groups[action];
  if (r.hostname !== new URL(expected).hostname || r.port !== 443 || r.negotiated_protocol !== "TLSv1.3" ||
      r.requested_group !== group || typeof r.negotiated_group !== "string" ||
      r.negotiated_group.toLowerCase() !== group.toLowerCase() ||
      r.hybrid_key_exchange !== (action === "hybrid") ||
      r.certificate_verification !== "VERIFIED" || r.hostname_verification !== "VERIFIED" ||
      r.overall_pqc_readiness !== "NOT_ASSESSED" || r.revocation_status !== "NOT_ASSESSED" ||
      typeof r.verified_chain_length !== "number" || !Number.isInteger(r.verified_chain_length) ||
      r.verified_chain_length < 1 || r.verified_chain_length > 10 ||
      typeof r.negotiated_cipher !== "string" ||
      !/^TLS_(AES_128_GCM_SHA256|AES_256_GCM_SHA384|CHACHA20_POLY1305_SHA256)$/.test(r.negotiated_cipher) ||
      (r.peer_signature_scheme !== null && (typeof r.peer_signature_scheme !== "string" ||
        !/^[a-zA-Z0-9_.+-]{1,128}$/.test(r.peer_signature_scheme)))) throw new Error(invalid);
  const paths = readPaths(r, r.verified_chain_length, r.anchor);
  const root = paths?.verified.at(-1);
  const anchor = containerMode && root ? root.cn || root.subject || ("SHA-256 " + root.fp) : r.anchor;
  return { hostname: r.hostname, ...(paths ? { paths } : {}), kind: "live", group, cipher: r.negotiated_cipher, count: r.verified_chain_length,
    signature: r.peer_signature_scheme ?? "Not reported", anchor } as const;
}
export type Result = ReturnType<typeof decodeResult>;

export class LabError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}
const messages = new Map([
  ["PUBLIC_DNS_REQUIRED", "The hostname could not be resolved safely to public addresses."],
  ["ANCHOR_UNAVAILABLE", "The local trust anchor could not be loaded or verified."],
  ["CERTIFICATE_VERIFICATION_FAILED", "The certificate could not be verified for this connection."],
  ["LIVE_DISABLED", "Live mode is off. Restart the local API with TLS_LAB_X1_LIVE=1."],
  ["ORIGIN_NOT_AUTHORIZED", "This site is outside your local allowlist. Check the FAQ or restore the demo URL."],
  ["INVALID_HTTPS_ORIGIN", "Use a public HTTPS hostname on port 443, without a path or credentials."],
  ["LOCAL_ONLY", containerMode ? "Open http://127.0.0.1:8080 and try again." : "Open the lab at http://127.0.0.1:5173 and try again."],
  ["BUSY", "Wait for the current connection to finish and allow two seconds between runs."],
  ["HANDSHAKE_TIMEOUT", "The handshake timed out. No result was verified."],
  ["HANDSHAKE_NOT_CONFIRMED", "The API could not confirm this handshake. Check the local client and trust setup."],
]);
export async function checkTls(url: string, mode: Action, signal: AbortSignal) {
  const expected = containerMode ? pageOrigin(url) : cleanOrigin(url);
  if (!expected) throw new LabError("INVALID_HTTPS_ORIGIN", containerMode ? "Enter an HTTPS URL with a public hostname on port 443 and no credentials." : "Use an HTTPS origin without a path, query, IP address or credentials.");
  const offline = containerMode ? "Local API unavailable. Check the running container." : "Local API unavailable. Check FastAPI on port 8011 and run the Vite dev server.";
  let response: Response;
  try {
    response = await fetch("/api/tls/handshake", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: expected, mode }), credentials: "omit", cache: "no-store", redirect: "error", signal,
    });
  } catch { throw new LabError("API_UNAVAILABLE", offline); }
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const code = (body as {detail?: unknown} | null)?.detail;
    if (typeof code === "string" && messages.has(code)) throw new LabError(code, messages.get(code)!);
    throw new LabError("API_UNAVAILABLE", offline);
  }
  if (body === null) throw new LabError("API_UNAVAILABLE", offline);
  return decodeResult(body, mode, expected);
}
