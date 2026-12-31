import { expect, it } from "vitest";
import { expiryNote, extensionRows } from "../services/certificatePolicy";

const ext = {
  basic_constraints_present:true, basic_constraints_ca:true, basic_constraints_critical:true,
  path_length_constraint:0, key_usage_present:true, key_usage_critical:true,
  digital_signature:false,key_cert_sign:true,crl_sign:true,extended_key_usage_present:true,
  extended_key_usage_critical:false, extended_key_usage_oids:["1.3.6.1.5.5.7.3.1","1.2.3.4"],
};
it("keeps a zero path limit distinct from no limit", () => {
  expect(extensionRows(ext)?.[1][1]).toBe("0");
  expect(extensionRows({...ext,path_length_constraint:null})?.[1][1]).toBe("Not specified");
});
it("preserves unrecognized purposes", () => {
  expect(extensionRows(ext)?.[3][1]).toContain("TLS server, OID 1.2.3.4");
});
it("rejects malformed usage flags", () => {
  expect(() => extensionRows({...ext,key_usage_present:false})).toThrow();
});
it("distinguishes a short issuance period from imminent expiry", () => {
  const start="2026-12-01T00:00:00Z", end="2026-12-07T00:00:00Z";
  expect(expiryNote(start,end,Date.parse(start))).toContain("Short-lived");
  expect(expiryNote(start,end,Date.parse(end)-1)).toContain("renewal");
  expect(expiryNote(start,end,Date.parse(end))).toBe("Expired");
});
