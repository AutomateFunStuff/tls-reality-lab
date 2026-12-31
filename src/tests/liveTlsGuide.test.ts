import { expect, it } from "vitest";
import { chainRoles, compareResults, explainExchange, guide, type Verified } from "../services/liveTlsGuide";

const hybrid: Verified = {
  kind: "live", hostname: "valid.x1.test-certs.letsencrypt.org", group: "X25519MLKEM768", count: 4, anchor: "ISRG Root X1",
  signature: "rsa_pss_rsae_sha256", cipher: "TLS_AES_128_GCM_SHA256",
};
const classic: Verified = { ...hybrid, group: "X25519" };

it("keeps hybrid key exchange separate from RSA authentication", () => {
  expect(explainExchange(hybrid)).toMatchObject({ hybrid: true, signatureType: "Classical" });
});
it("does not infer the category of an unknown signature", () => {
  expect(explainExchange({...hybrid, signature: "Not reported"}).signatureType).toBe("Unclassified");
});
it("keeps classical explanations specific to X25519", () => {
  expect(explainExchange(classic).exchange).not.toContain("ML-KEM");
});
it("shows only positions and the reported anchor", () => {
  expect(chainRoles(hybrid)).toEqual(["Server certificate","Intermediate 1","Intermediate 2","ISRG Root X1"]);
  expect(chainRoles({...classic, count: 2})).toEqual(["Server certificate","ISRG Root X1"]);
});
it("ties the guide to the observed cipher and signature", () => {
  const steps = guide(hybrid);
  expect(steps[1].value).toBe(hybrid.cipher);
  expect(steps[4].value).toBe(hybrid.signature);
  expect(steps[2].value).toBe("Unavailable");
});
it("keeps comparison order independent of which run came first", () => {
  expect(compareResults(hybrid, classic)).toEqual(compareResults(classic, hybrid));
  expect(compareResults(hybrid, classic)[0]).toEqual(["Key exchange", classic.group, hybrid.group]);
});
it("does not compare two reports of the same mode", () => {
  expect(() => compareResults(hybrid, hybrid)).toThrow();
});

it("rejects comparisons across hostnames", () => {
  expect(() => compareResults(hybrid, {...classic, hostname:"other.example.org"})).toThrow("same hostname");
});
