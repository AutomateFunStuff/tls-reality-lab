const purposes = new Map([
  ["1.3.6.1.5.5.7.3.1","TLS server"], ["1.3.6.1.5.5.7.3.2","TLS client"],
  ["1.3.6.1.5.5.7.3.3","Code signing"], ["1.3.6.1.5.5.7.3.4","Email protection"],
  ["1.3.6.1.5.5.7.3.9","OCSP signing"], ["2.5.29.37.0","Any extended key usage"],
]);

export function extensionRows(raw: unknown) {
  if (raw === undefined) return null;
  const invalid = () => new Error("Invalid certificate extension evidence.");
  if (!raw || typeof raw !== "object") throw invalid();
  const e = raw as Record<string, unknown>;
  function read(name: string, flags: string[]) {
    const present = e[name + "_present"];
    if (typeof present !== "boolean") throw invalid();
    for (const key of [name + "_critical", ...flags]) {
      if (present ? typeof e[key] !== "boolean" : e[key] !== null) throw invalid();
    }
    return present ? (e[name + "_critical"] ? " · critical" : " · noncritical") : "";
  }
  const basic = read("basic_constraints", ["basic_constraints_ca"]);
  const usage = read("key_usage", ["digital_signature","key_cert_sign","crl_sign"]);
  const extended = read("extended_key_usage", []);
  const length = e.path_length_constraint;
  if (length !== null && (typeof length !== "number" || !Number.isInteger(length) ||
      length < 0 || e.basic_constraints_ca !== true)) throw invalid();
  const ids = e.extended_key_usage_oids;
  if (extended ? !Array.isArray(ids) || ids.length < 1 || ids.length > 32 ||
      ids.some(i => typeof i !== "string" || !/^[0-2](?:\.\d+)+$/.test(i)) : ids !== null) throw invalid();
  const selected = [e.digital_signature && "Digital signature", e.key_cert_sign && "Certificate signing",
    e.crl_sign && "CRL signing"].filter(Boolean).join(", ");
  return [
    ["Basic constraints", basic ? (e.basic_constraints_ca ? "CA" : "End entity") + basic : "Absent"],
    ["Path length limit", length === null ? "Not specified" : String(length)],
    ["Usage (3 flags checked)", usage ? (selected || "None of these three") + usage : "Absent"],
    ["Extended key usage", Array.isArray(ids) ?
      ids.map(id => purposes.get(id) ?? "OID " + id).join(", ") + extended : "Absent"],
  ];
}

export function expiryNote(start: string, end: string, now: number) {
  const duration = Date.parse(end) - Date.parse(start);
  const remaining = Date.parse(end) - now;
  if (remaining <= 0) return "Expired";
  if (remaining > duration) return "Not yet valid";
  if (duration <= 7 * 86400000) return remaining <= 86400000 ?
    "Short-lived · under a day left. Check renewal." : "Short-lived · issued for seven days or less";
  if (remaining <= 7 * 86400000) return "Within seven days of expiry. Check renewal.";
  if (remaining <= 30 * 86400000) return "Within 30 days of expiry.";
  return "More than 30 days left";
}

export function expiryTone(start: string, end: string, now: number) {
  const day = 86400000;
  const until = Date.parse(end);
  const from = Date.parse(start);
  if (now >= until || now < from) return "invalid";
  const remaining = until - now;
  if (until - from <= 7 * day) return remaining <= day ? "urgent" : "normal";
  if (remaining <= 7 * day) return "urgent";
  return remaining <= 30 * day ? "soon" : "normal";
}
