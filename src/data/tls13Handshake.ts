
import type { HandshakeScenario } from "../types/handshake";

export const tls13Handshake: HandshakeScenario = {

  id: "tls13-full-handshake",

  title: "TLS 1.3 Full Handshake",

  version: "TLS 1.3",

  source: "SIMULATED",

  description:
    "A simulated certificate-based TLS 1.3 handshake demonstrating protocol negotiation, key establishment, server authentication and handshake integrity.",

  messages: [

    // ======================================
    // 1. ClientHello
    // ======================================

    {
      id: 1,

      name: "ClientHello",

      sender: "CLIENT",

      receiver: "SERVER",

      protection: "PLAINTEXT",

      summary:
        "The client advertises its supported TLS capabilities.",

      explanation:
        "The client initiates the TLS handshake by offering supported protocol versions, cipher suites, key exchange groups, public key shares and signature schemes. The server has not selected any parameters yet.",

      fields: [

        {
          name: "Legacy Version",
          value: "0x0303",
          explanation:
            "Compatibility field retained in TLS 1.3. The actual protocol version is negotiated using the Supported Versions extension.",
        },

        {
          name: "Supported Versions",
          value: "TLS 1.3, TLS 1.2",
          explanation:
            "Protocol versions supported by the client.",
        },

        {
          name: "Cipher Suites",
          value:
            "TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384",
          explanation:
            "Illustrative TLS 1.3 cipher suites offered by the client. TLS 1.2 cipher suites are omitted from this simplified scenario.",
        },

        {
          name: "Supported Groups",
          value: "X25519, secp256r1",
          explanation:
            "Key establishment groups supported by the client.",
        },

        {
          name: "Key Share",
          value: "X25519 public key share",
          explanation:
            "Illustrative public key share associated with the X25519 group. No actual key material is generated.",
        },

        {
          name: "Signature Algorithms",
          value:
            "rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256",
          explanation:
            "Signature schemes supported by the client for authentication.",
        },

        {
          name: "SNI",
          value: "www.example.com",
          explanation:
            "Server Name Indication identifies the requested hostname and helps the server select an appropriate TLS configuration and certificate.",
        },

        {
          name: "ALPN",
          value: "h2, http/1.1",
          explanation:
            "Application protocols offered by the client.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc8446#section-4.1.2",
    },


    // ======================================
    // 2. ServerHello
    // ======================================

    {
      id: 2,

      name: "ServerHello",

      sender: "SERVER",

      receiver: "CLIENT",

      protection: "PLAINTEXT",

      summary:
        "The server selects the TLS negotiation parameters.",

      explanation:
        "The server selects a compatible protocol version, cipher suite and key establishment group from the client's advertised capabilities.",

      fields: [

        {
          name: "Legacy Version",
          value: "0x0303",
          explanation:
            "Compatibility field used by TLS 1.3.",
        },

        {
          name: "Selected Version",
          value: "TLS 1.3",
          explanation:
            "The protocol version selected by the server.",
        },

        {
          name: "Selected Cipher Suite",
          value: "TLS_AES_128_GCM_SHA256",
          explanation:
            "The selected TLS 1.3 cipher suite specifies AES-128-GCM authenticated encryption and SHA-256 as its associated hash algorithm.",
        },

        {
          name: "Selected Key Exchange Group",
          value: "X25519",
          explanation:
            "The selected classical elliptic-curve key establishment group.",
        },

        {
          name: "Server Key Share",
          value: "X25519 public key share",
          explanation:
            "Illustrative server public key share associated with the selected group.",
        },

        {
          name: "Key Agreement",
          value: "Ephemeral Diffie-Hellman",
          explanation:
            "The key establishment method represented in this simulated handshake.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc8446#section-4.1.3",
    },


    // ======================================
    // 3. EncryptedExtensions
    // ======================================

    {
      id: 3,

      name: "EncryptedExtensions",

      sender: "SERVER",

      receiver: "CLIENT",

      protection: "ENCRYPTED",

      summary:
        "The server communicates additional negotiated parameters.",

      explanation:
        "EncryptedExtensions is a protected TLS 1.3 handshake message. It communicates additional server-selected parameters that are not included in ServerHello.",

      fields: [

        {
          name: "Selected ALPN",
          value: "h2",
          explanation:
            "The server selects HTTP/2 as the application protocol.",
        },

        {
          name: "Encryption Algorithm",
          value: "AES-128-GCM",
          explanation:
            "Authenticated encryption algorithm associated with the selected cipher suite.",
        },

        {
          name: "Message Visibility",
          value: "Encrypted",
          explanation:
            "A passive network observer cannot directly inspect the contents of this protected handshake message.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc8446#section-4.3.1",
    },


    // ======================================
    // 4. Certificate
    // ======================================

    {
      id: 4,

      name: "Certificate",

      sender: "SERVER",

      receiver: "CLIENT",

      protection: "ENCRYPTED",

      summary:
        "The server presents its certificate chain.",

      explanation:
        "The server presents its identity certificate and supporting intermediate certificates. The client evaluates the certificate chain, hostname, validity and applicable trust requirements.",

      fields: [

        {
          name: "Certificate Subject",
          value: "www.example.com",
          explanation:
            "The identity represented by the simulated server certificate.",
        },

        {
          name: "Subject Alternative Name",
          value: "DNS:www.example.com",
          explanation:
            "DNS identity used for hostname verification.",
        },

        {
          name: "Public Key Algorithm",
          value: "Elliptic Curve P-256",
          explanation:
            "The public key algorithm and curve associated with the server certificate.",
        },

        {
          name: "Certificate Signature Algorithm",
          value: "ecdsa-with-SHA256",
          explanation:
            "The signature algorithm used by the issuing certificate authority to sign the server certificate.",
        },

        {
          name: "Certificate Chain",
          value: "Leaf and intermediate certificates",
          explanation:
            "Certificates presented to support construction of a trusted certification path.",
        },

        {
          name: "Trust Anchor",
          value: "Trusted Root CA",
          explanation:
            "The locally trusted certificate authority represented in this simulation.",
        },

        {
          name: "Certificate Validation",
          value: "Successful in this simulation",
          explanation:
            "The scenario assumes successful certificate validation. No real certificate verification is performed.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc8446#section-4.4.2",
    },


    // ======================================
    // 5. CertificateVerify
    // ======================================

    {
      id: 5,

      name: "CertificateVerify",

      sender: "SERVER",

      receiver: "CLIENT",

      protection: "ENCRYPTED",

      summary:
        "The server demonstrates possession of its certificate's corresponding signing key.",

      explanation:
        "CertificateVerify authenticates the server by providing a digital signature associated with the handshake transcript. The client verifies the signature using the certificate's public key.",

      fields: [

        {
          name: "Signature Scheme",
          value: "ecdsa_secp256r1_sha256",
          explanation:
            "The signature scheme used for server handshake authentication.",
        },

        {
          name: "Transcript Hash",
          value: "SHA-256",
          explanation:
            "Hash algorithm associated with the handshake transcript in this scenario.",
        },

        {
          name: "Signature Context",
          value: "TLS 1.3, server CertificateVerify",
          explanation:
            "Context identifying the purpose and direction of the handshake signature.",
        },

        {
          name: "Verification Key",
          value: "Server certificate public key",
          explanation:
            "The public key used to verify the server's handshake signature.",
        },

        {
          name: "Authentication Result",
          value: "Successful in this simulation",
          explanation:
            "The scenario assumes successful server authentication. No digital signature is generated or verified by the portal.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc8446#section-4.4.3",
    },


    // ======================================
    // 6. Server Finished
    // ======================================

    {
      id: 6,

      name: "Finished",

      sender: "SERVER",

      receiver: "CLIENT",

      protection: "ENCRYPTED",

      summary:
        "The server sends its handshake completion verification message.",

      explanation:
        "The server Finished message provides handshake integrity verification and key confirmation. The client must successfully verify this message before continuing.",

      fields: [

        {
          name: "Message Direction",
          value: "Server to Client",
          explanation:
            "Identifies the sender and receiver of this Finished message.",
        },

        {
          name: "Verification Purpose",
          value: "Handshake integrity and key confirmation",
          explanation:
            "Confirms the integrity of the preceding handshake and the expected cryptographic state.",
        },

        {
          name: "Verification Result",
          value: "Successful in this simulation",
          explanation:
            "The scenario assumes successful verification without performing cryptographic computation.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc8446#section-4.4.4",
    },


    // ======================================
    // 7. Client Finished
    // ======================================

    {
      id: 7,

      name: "Finished",

      sender: "CLIENT",

      receiver: "SERVER",

      protection: "ENCRYPTED",

      summary:
        "The client completes the simulated TLS handshake.",

      explanation:
        "The client sends its Finished message. Successful server verification completes the handshake represented by this scenario.",

      fields: [

        {
          name: "Message Direction",
          value: "Client to Server",
          explanation:
            "Identifies the sender and receiver of this Finished message.",
        },

        {
          name: "Verification Purpose",
          value: "Handshake integrity and key confirmation",
          explanation:
            "Confirms the integrity of the handshake from the client's side.",
        },

        {
          name: "Application Encryption",
          value: "AES-128-GCM",
          explanation:
            "Authenticated encryption algorithm selected for application record protection.",
        },

        {
          name: "Client Certificate Authentication",
          value: "Not requested",
          explanation:
            "This scenario represents server-authenticated TLS rather than mutual TLS.",
        },

        {
          name: "Handshake Status",
          value: "Complete",
          explanation:
            "The simulated handshake has completed successfully. No actual network connection is established.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc8446#section-4.4.4",
    },

  ],

};
