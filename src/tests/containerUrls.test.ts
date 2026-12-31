import { expect, it, vi } from "vitest";
import { pageOrigin } from "../services/liveTls";

it("discards paths, query values and fragments before use", () => {
  expect(pageOrigin("https://EXAMPLE.org:443/private/path?q=private#fragment")).toBe("https://example.org");
});
it("rejects ambiguous authorities, credentials and unsupported schemes", () => {
  for (const input of ["https://user:pass@example.org/p", "https://example.org:8080/",
    "https://127.0.0.1", "https://[::1]/", "http://example.org", "https://ex\\ample.org",
    "https://example.org\n/path", "https://example.org%2f/path", "https://@example.org"]) {
    expect(pageOrigin(input)).toBeNull();
  }
});


it("posts only the public origin and checks image trust membership", async () => {
  const fp = "A".repeat(64);
  vi.stubEnv("VITE_LAB_CONTAINER", "1");
  vi.stubEnv("VITE_LAB_ROOTS", fp);
  vi.resetModules();
  const send = vi.fn().mockResolvedValue(Response.json({
    mode: "preview", authorization: "ALLOWED", origin: "https://example.org",
    anchor: "Web PKI", dns_performed: false, handshake_performed: false,
  }));
  vi.stubGlobal("fetch", send);
  try {
    const { checkTls } = await import("../services/liveTls");
    const { webPin } = await import("../services/liveCertificates");
    await checkTls("https://example.org/page?q=secret", "preview", new AbortController().signal);
    expect(JSON.parse(send.mock.calls[0][1].body)).toEqual({url:"https://example.org",mode:"preview"});
    expect(webPin("Web PKI/" + fp)).toBe(fp);
    expect(webPin("Web PKI/" + "B".repeat(64))).toBeUndefined();
  } finally {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    vi.resetModules();
  }
});
