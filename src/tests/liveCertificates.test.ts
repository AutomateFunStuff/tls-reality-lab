import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import LiveCertificateViewer from "../components/LiveCertificateViewer";
import { expect, it } from "vitest";
import { algorithm, lifetime, readPaths, x1Fingerprint } from "../services/liveCertificates";

const leaf = {
  version:3, subject:"CN=Demo", issuer:"CN=Example intermediate", common_name:"Demo",
  serial_number:"0A", sha256_fingerprint:"1".repeat(64), not_before:"2026-01-01T00:00:00Z",
  not_after:"2027-01-01T00:00:00Z", public_key_algorithm:"1.2.840.10045.2.1",
  public_key_bits:256, public_key_security_bits:128, public_key_curve:"prime256v1",
  signature_algorithm:"1.2.840.10045.4.3.2", dns_sans:["example.com"], ip_sans:[],
};
const ca = {...leaf, sha256_fingerprint:"2".repeat(64), common_name:null};
const root = {...ca, sha256_fingerprint:x1Fingerprint};
const both = {peer_chain:[leaf,ca], verified_chain:[leaf,ca,root]};

it("shows server and verified paths independently", () => {
  const result = readPaths(both,3);
  expect(result?.peer).toHaveLength(2);
  expect(result?.verified[2].fp).toBe(x1Fingerprint);
  expect(result?.verified[0].dns).toEqual(["example.com"]);
});
it("supports summary-only responses but rejects incomplete pairs", () => {
  expect(readPaths({},3)).toBeNull();
  expect(() => readPaths({peer_chain:[leaf]},3)).toThrow();
});
it("validates root and count", () => {
  expect(() => readPaths(both,4)).toThrow();
  expect(() => readPaths({...both, verified_chain:[leaf,ca]},2)).toThrow();
});
it("rejects duplicate and conflicting fingerprints", () => {
  expect(() => readPaths({...both,peer_chain:[leaf,leaf]},3)).toThrow();
  expect(() => readPaths({...both,peer_chain:[leaf,{...ca,issuer:"changed"}]},3)).toThrow();
});
it("checks that both paths begin with the same leaf", () => {
  expect(() => readPaths({...both,peer_chain:[ca]},3)).toThrow();
});
it("rejects malformed timestamps and non-string SAN entries", () => {
  for (const change of [{not_after:"2026-02-30T00:00:00Z"},{dns_sans:[42]}]) {
    expect(() => readPaths({...both,peer_chain:[leaf,{...ca,...change,sha256_fingerprint:"4".repeat(64)}]},3)).toThrow();
  }
});
it("uses UTC whole days and handles expiry boundaries", () => {
  const period={start:leaf.not_before,end:leaf.not_after};
  const end=Date.parse(period.end);
  expect(lifetime(period,end-86400000)).toBe("1 day left");
  expect(lifetime(period,end-1)).toBe("Under 24 hours left");
  expect(lifetime(period,end)).toBe("Expired");
  expect(lifetime(period,0)).toBe("Not yet valid");
});
it("retains the numeric OID for unfamiliar algorithms", () => {
  expect(algorithm("1.2.3.4")).toBe("OID 1.2.3.4");
  expect(algorithm(leaf.signature_algorithm)).toBe("ECDSA / SHA-256");
});

function renderLeaf(change: Record<string, unknown>) {
  const server = { ...leaf, ...change };
  const paths = readPaths({peer_chain:[server], verified_chain:[server,root]},2);
  if (!paths) throw new Error("Missing test paths");
  return renderToStaticMarkup(createElement(LiveCertificateViewer, {paths}));
}

it("labels a SAN-only leaf without inventing a common name or subject", () => {
  const html = renderLeaf({common_name:null, subject:null});
  expect(html).toContain("DNS SAN · example.com");
  expect(html).toContain("<dt>Common name</dt><dd><bdi>Not reported</bdi>");
  expect(html).toContain("<dt>Subject</dt><dd><bdi>Not reported</bdi>");
  expect(html).toContain(leaf.sha256_fingerprint);
});
it("labels an IP-only leaf and marks absent DNS names", () => {
  const html = renderLeaf({common_name:null, subject:null, dns_sans:[], ip_sans:["192.0.2.1"]});
  expect(html).toContain("IP SAN · 192.0.2.1");
  expect(html).toContain("<dt>DNS names</dt><dd><bdi>None reported</bdi>");
});
it("preserves the common name and labels both empty SAN rows", () => {
  const html = renderLeaf({dns_sans:[]});
  expect(html).toContain("<bdi>Demo</bdi>");
  expect(html.match(/None reported/g)).toHaveLength(2);
});

it("binds a non-demo chain to its named root", () => {
  const fp = "D947432ABDE7B7FA90FC2E6B59101B1280E0E1C7E4E40FA3C6887FFF57A7F4CF";
  const pair = {...both,verified_chain:[leaf, ca, {...root,sha256_fingerprint:fp}]};
  expect(readPaths(pair,3,"GTS Root R1")?.verified.at(-1)?.fp).toBe(fp);
  expect(() => readPaths(pair,3,"GTS Root R4")).toThrow();
  expect(() => readPaths(pair,3)).toThrow();
});
