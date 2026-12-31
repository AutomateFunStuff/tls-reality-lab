import { extensionRows } from "./certificatePolicy";
export const x1Fingerprint = "96BCEC06264976F37460779ACF28C5A7CFE8A3C0AAE11A8FFCEE05C0BDDF08C6";
export const rootPins = new Map([
  ["ISRG Root X1", x1Fingerprint],
  ["ISRG Root X2", "69729B8E15A86EFC177A57AFB7171DFC64ADD28C2FCA8CF1507E34453CCB1470"],
  ["DigiCert Global Root G2", "CB3CCBB76031E5E0138F8DD39A23F9DE47FFC35E43C1144CEA27D46A5AB1CB5F"],
  ["DigiCert Global Root G3", "31AD6648F8104138C738F39EA4320133393E3A18CC02296EF97C2AC9EF6731D0"],
  ["GTS Root R1", "D947432ABDE7B7FA90FC2E6B59101B1280E0E1C7E4E40FA3C6887FFF57A7F4CF"],
  ["GTS Root R4", "349DFA4058C5E263123B398AE795573C4E1313C83FE68F93556CD5E8031B3C7D"],
  ["Amazon Root CA 1", "8ECDE6884F3D87B1125BA31AC3FCB13D7016DE7F57CC904FE1CB97C6AE98196E"],
]);
export const containerMode = import.meta.env.VITE_LAB_CONTAINER === "1";
const webRoots = new Set<string>((import.meta.env.VITE_LAB_ROOTS ?? "").split(","));
export function webPin(anchor: string) {
  const fp = /^Web PKI\/([A-F0-9]{64})$/.exec(anchor)?.[1];
  return containerMode && fp && webRoots.has(fp) ? fp : undefined;
}
const failure = "The certificate paths are incomplete or inconsistent.";
function ensure(ok: unknown): asserts ok {
  if (!ok) throw new Error(failure);
}
function text(v: unknown, max: number) {
  ensure(typeof v === "string" && v.length > 0 && v.length <= max &&
    !/[\p{Cc}\p{Bidi_Control}]/u.test(v));
  return v;
}
function optional(v: unknown, max = 2048) { return v === null ? null : text(v, max); }
function bits(v: unknown) {
  if (v === null) return null;
  ensure(typeof v === "number" && Number.isInteger(v) && v > 0 && v <= 1048576);
  return v;
}
function oid(v: unknown) {
  const value = text(v,128);
  ensure(/^[0-2](?:\.\d+)+$/.test(value));
  return value;
}
function utc(v: unknown) {
  const value = text(v,20);
  ensure(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value) && Number.isFinite(Date.parse(value))
    && new Date(value).toISOString() === value.replace("Z",".000Z"));
  return value;
}
function certificate(input: unknown) {
  ensure(input && typeof input === "object" && !Array.isArray(input));
  const c = input as Record<string, unknown>;
  const fp = text(c.sha256_fingerprint,64);
  const serial = text(c.serial_number,128);
  const start = utc(c.not_before), end = utc(c.not_after);
  ensure(/^[A-F0-9]{64}$/.test(fp) && /^[A-F0-9]+$/.test(serial) && start <= end);
  ensure(Array.isArray(c.dns_sans) && Array.isArray(c.ip_sans) && c.dns_sans.length + c.ip_sans.length <= 100);
  ensure(c.version === 1 || c.version === 2 || c.version === 3);
  return {extensions: extensionRows(c.extensions), fp, serial, start, end, version:c.version, cn:optional(c.common_name,253),
    subject:optional(c.subject), issuer:optional(c.issuer), key:oid(c.public_key_algorithm),
    bits:bits(c.public_key_bits), security:bits(c.public_key_security_bits), curve:optional(c.public_key_curve,128),
    signature:oid(c.signature_algorithm), dns:c.dns_sans.map(v => text(v,253)), ips:c.ip_sans.map(v => text(v,45))};
}
export type LiveCertificate = ReturnType<typeof certificate>;

export function readPaths(data: Record<string, unknown>, length: number, anchor = "ISRG Root X1") {
  const pin = containerMode ? webPin(anchor) : rootPins.get(anchor);
  ensure(pin);
  if (anchor === "ISRG Root X1" && data.peer_chain === undefined && data.verified_chain === undefined) return null;
  const known = new Map<string,string>();
  function read(raw: unknown) {
    ensure(Array.isArray(raw) && raw.length > 0 && raw.length <= 10);
    const seen = new Set<string>();
    return raw.map(v => {
      const c = certificate(v);
      const encoded = JSON.stringify(c);
      ensure(!seen.has(c.fp) && (!known.has(c.fp) || known.get(c.fp) === encoded));
      seen.add(c.fp);
      known.set(c.fp, encoded);
      return c;
    });
  }
  const peer = read(data.peer_chain), verified = read(data.verified_chain);
  ensure(verified.length === length && length >= 2 && peer[0].fp === verified[0].fp &&
    verified.at(-1)?.fp === pin);
  return { peer, verified };
}
export type Paths = NonNullable<ReturnType<typeof readPaths>>;

const algorithms = new Map([
  ["1.2.840.113549.1.1.1","RSA"], ["1.2.840.10045.2.1","EC"], ["1.3.101.112","Ed25519"],
  ["1.3.101.113","Ed448"], ["1.2.840.113549.1.1.10","RSA-PSS"],
  ["1.2.840.113549.1.1.11","RSA / SHA-256"], ["1.2.840.113549.1.1.12","RSA / SHA-384"],
  ["1.2.840.113549.1.1.13","RSA / SHA-512"], ["1.2.840.10045.4.3.2","ECDSA / SHA-256"],
  ["1.2.840.10045.4.3.3","ECDSA / SHA-384"], ["1.2.840.10045.4.3.4","ECDSA / SHA-512"],
]);
export function algorithm(id:string) { return algorithms.get(id) ?? "OID " + id; }
export function lifetime(c: Pick<LiveCertificate,"start"|"end">, now: number) {
  if (now < Date.parse(c.start)) return "Not yet valid";
  const ms = Date.parse(c.end) - now;
  if (ms <= 0) return "Expired";
  const days = Math.floor(ms / 86400000);
  return days < 1 ? "Under 24 hours left" : days + (days === 1 ? " day left" : " days left");
}
