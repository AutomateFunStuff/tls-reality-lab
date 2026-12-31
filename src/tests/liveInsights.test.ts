import { expect, it } from "vitest";
import { diagnose, insights } from "../services/liveInsights";
import { LabError } from "../services/liveTls";
import type { Verified } from "../services/liveTlsGuide";

const report: Verified = { kind:"live", hostname:"lab.example.org", group:"X25519",
  cipher:"TLS_AES_256_GCM_SHA384", signature:"Not reported", count:3, anchor:"ISRG Root X1" };
it("binds the explanation to the negotiated hash and cipher", () => {
  expect(insights(report)).toMatchObject({cipher:"AES-256-GCM",hash:"SHA-384"});
  expect(insights({...report,cipher:"TLS_CHACHA20_POLY1305_SHA256"}).cipher).toBe("ChaCha20-Poly1305");
});
it("leaves hybrid support unknown after a classical connection", () => {
  expect(insights(report).exchangeNote).toContain("unknown");
});
it("keeps hybrid and unknown authentication separate", () => {
  expect(insights({...report,group:"X25519MLKEM768"})).toMatchObject({hybrid:true,signatureType:"Unclassified"});
});
it("identifies an origin rejection by code", () => {
  expect(diagnose(new LabError("ORIGIN_NOT_AUTHORIZED","denied"),false).action).toContain("before DNS");
});
it("does not infer policy rejection from an arbitrary error string", () => {
  expect(diagnose(new Error("ORIGIN_NOT_AUTHORIZED"),false).title).toBe("Result rejected");
});
it("distinguishes the local timeout", () => {
  expect(diagnose(new Error(),true).title).toBe("Local timeout");
});
