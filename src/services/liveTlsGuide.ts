import { groups, type Result } from "./liveTls";

export type Verified = Extract<Result, { kind: "live" }>;

export function explainExchange(report: Verified) {
  const hybrid = report.group === groups.hybrid;
  const classicalSignature = /^(rsa_|ecdsa_|ed25519$|ed448$)/i.test(report.signature);
  return {
    hybrid,
    signatureType: classicalSignature ? "Classical" : "Unclassified",
    exchange: hybrid
      ? "X25519 and ML-KEM-768 both contribute to the shared secret."
      : "X25519 establishes the shared secret using classical elliptic-curve cryptography.",
    authentication: classicalSignature
      ? "The server used a classical signature to authenticate the handshake."
      : "The reported signature does not establish the authentication category.",
  };
}

export function chainRoles(report: Verified) {
  if (report.count < 2) return [report.anchor];
  return Array.from({ length: report.count }, (_, index) =>
    index === 0 ? "Server certificate" : index === report.count - 1
      ? report.anchor : "Intermediate " + index);
}

export function guide(report: Verified) {
  return [
    { title: "ClientHello", from: "Client", to: "Server",
      text: "The client offers TLS parameters and a key share. The lab requests one key exchange group.",
      field: "Requested group", value: report.group },
    { title: "ServerHello", from: "Server", to: "Client",
      text: "The server selects the cipher suite and returns its key share. " + explainExchange(report).exchange,
      field: "Negotiated cipher", value: report.cipher },
    { title: "EncryptedExtensions", from: "Server", to: "Client",
      text: "The server sends additional negotiated parameters under handshake encryption. This API does not expose extension values.",
      field: "Extension details", value: "Unavailable" },
    { title: "Certificate", from: "Server", to: "Client",
      text: "The client builds a path from the server certificate to a trusted root. The verified path may include certificates the server did not send.",
      field: "Verified path", value: report.count + " certificates · " + report.anchor },
    { title: "CertificateVerify", from: "Server", to: "Client",
      text: "The server signs the handshake transcript to prove control of its certificate key. This signature is separate from the key exchange.",
      field: "Peer signature", value: report.signature },
    { title: "Finished", from: "Both", to: "peers",
      text: "The server and client each authenticate the handshake transcript. This lab stops after the TLS handshake and sends no HTTP request to the test site.",
      field: "Handshake", value: "Completed" },
  ];
}

export function compareResults(a: Verified, b: Verified) {
  if (a.hostname !== b.hostname) throw new Error("Comparison requires the same hostname.");
  if (a.group === b.group) throw new Error("Two different exchange modes are required.");
  const [classic, hybrid] = a.group === groups.classical ? [a, b] : [b, a];
  return [
    ["Key exchange", classic.group, hybrid.group],
    ["Protocol", "TLS 1.3", "TLS 1.3"],
    ["Cipher suite", classic.cipher, hybrid.cipher],
    ["Peer signature", classic.signature, hybrid.signature],
    ["Verified chain length", String(classic.count), String(hybrid.count)],
    ["Leaf SHA-256", classic.paths?.verified[0]?.fp ?? "Not reported", hybrid.paths?.verified[0]?.fp ?? "Not reported"],
    ["Trust anchor", classic.anchor, hybrid.anchor],
  ] as const;
}
