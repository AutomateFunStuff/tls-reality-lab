import { afterEach, expect, it, vi } from "vitest";
import { checkTls, decodeResult, host, isDemoOrigin, origin } from "../services/liveTls";

const hybrid = {
  hostname: host, port: 443, negotiated_protocol: "TLSv1.3", negotiated_group: "X25519MLKEM768",
  requested_group: "X25519MLKEM768", negotiated_cipher: "TLS_AES_128_GCM_SHA256",
  peer_signature_scheme: "rsa_pss_rsae_sha256", verified_chain_length: 4, anchor: "ISRG Root X1",
  certificate_verification: "VERIFIED", hostname_verification: "VERIFIED",
  revocation_status: "NOT_ASSESSED", hybrid_key_exchange: true, overall_pqc_readiness: "NOT_ASSESSED",
};
const preview = { origin, mode: "preview", authorization: "ALLOWED", anchor: hybrid.anchor,
  dns_performed: false, handshake_performed: false };
const signal = new AbortController().signal;
afterEach(() => { vi.unstubAllGlobals(); });

it("accepts a root slash and explicit port", () => {
  expect(isDemoOrigin(origin.toUpperCase() + ":443/")).toBe(true);
});
it("blocks malformed URL input before fetch", async () => {
  const post = vi.fn();
  vi.stubGlobal("fetch", post);
  for (const input of ["http://example.com", origin + "/a", origin + "?secret", "https://127.0.0.1", "https://user:secret@example.com"]) {
    await expect(checkTls(input, "preview", signal)).rejects.toThrow();
  }
  expect(post).not.toHaveBeenCalled();
});
it("posts one credential-free request to the local route", async () => {
  const post = vi.fn().mockResolvedValue(Response.json(preview));
  vi.stubGlobal("fetch", post);
  expect(await checkTls(origin, "preview", signal)).toEqual({kind: "preview", anchor: hybrid.anchor});
  expect(post).toHaveBeenCalledOnce();
  expect(post).toHaveBeenCalledWith("/api/tls/handshake", expect.objectContaining({
    method: "POST", credentials: "omit", cache: "no-store", redirect: "error",
    body: JSON.stringify({url: origin, mode: "preview"}),
  }));
});
it("keeps preview and live results separate", () => {
  expect(() => decodeResult(preview, "hybrid")).toThrow();
  expect(() => decodeResult({...preview, dns_performed: true}, "preview")).toThrow();
});
it("checks the hybrid group", () => {
  expect(decodeResult(hybrid, "hybrid")).toMatchObject({kind: "live", group: "X25519MLKEM768"});
});
it("accepts OpenSSL lowercase classical evidence", () => {
  expect(decodeResult({...hybrid, requested_group: "X25519", negotiated_group: "x25519",
    hybrid_key_exchange: false}, "classical")).toMatchObject({group:"X25519"});
});
it("rejects fallback or mismatched evidence", () => {
  for (const change of [{negotiated_group:"X25519"}, {hostname:"example.com"}, {port:444},
    {anchor:"other"}, {hostname_verification:"FAILED"}, {certificate_verification:"FAILED"},
    {verified_chain_length:0}, {hybrid_key_exchange:false}, {overall_pqc_readiness:"READY"}]) {
    expect(() => decodeResult({...hybrid, ...change}, "hybrid")).toThrow();
  }
});
it("explains a disabled API without retrying", async () => {
  const post = vi.fn().mockResolvedValue(Response.json({detail:"LIVE_DISABLED"}, {status:403}));
  vi.stubGlobal("fetch", post);
  await expect(checkTls(origin, "classical", signal)).rejects.toThrow("Live mode is off");
  expect(post).toHaveBeenCalledOnce();
});

it("binds custom results to the URL supplied by the user", () => {
  const site = "https://lab.example.org";
  expect(() => decodeResult(hybrid, "hybrid", site)).toThrow();
  expect(decodeResult({...hybrid, hostname:"lab.example.org"}, "hybrid", site)).toMatchObject({hostname:"lab.example.org"});
  expect(() => decodeResult(preview, "preview", site)).toThrow();
});
it("stops on a denied origin without retrying", async () => {
  const post=vi.fn().mockResolvedValue(Response.json({detail:"ORIGIN_NOT_AUTHORIZED"},{status:403}));
  vi.stubGlobal("fetch",post);
  await expect(checkTls("https://example.org","preview",signal)).rejects.toThrow("allowlist");
  expect(post).toHaveBeenCalledOnce();
});

it("keeps the demo bound to X1 in preview and live mode", () => {
  expect(() => decodeResult({...preview, anchor:"GTS Root R1"}, "preview")).toThrow();
  expect(() => decodeResult({...hybrid, anchor:"GTS Root R1"}, "hybrid")).toThrow();
});
it("reports the configured root for an extra site without network evidence", () => {
  const site = "https://lab.example.org";
  const data = {...preview, origin:site, anchor:"Amazon Root CA 1"};
  expect(decodeResult(data, "preview", site)).toEqual({kind:"preview",anchor:data.anchor});
  expect(() => decodeResult({...data,anchor:"Unlisted"}, "preview", site)).toThrow();
  expect(() => decodeResult({...data,dns_performed:true}, "preview", site)).toThrow();
});
it("requires full certificate paths for newly supported roots", () => {
  expect(() => decodeResult({...hybrid, hostname:"lab.example.org", anchor:"GTS Root R4"},
    "hybrid","https://lab.example.org")).toThrow();
});
